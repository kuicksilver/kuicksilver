// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.http2.core

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http2.Http2ErrorCode
import io.kuicksilver.http2.Http2Settings
import io.kuicksilver.http2.frame.Frame
import io.kuicksilver.http2.frame.FrameDecoder
import io.kuicksilver.http2.frame.FrameEncoder
import io.kuicksilver.http2.frame.FrameType
import io.kuicksilver.http2.frame.H2
import io.kuicksilver.http2.frame.H2ConnectionError
import io.kuicksilver.http2.frame.H2StreamError
import io.kuicksilver.http2.frame.SettingId
import io.kuicksilver.http2.hpack.HpackDecoder
import io.kuicksilver.http2.hpack.HpackEncoder
import io.kuicksilver.http2.hpack.entrySize
import io.kuicksilver.http2.message.withOctetValues

/** Which end of the connection this core is. */
internal enum class Role { CLIENT, SERVER }

/**
 * The sans-IO state of one HTTP/2 connection (RFC 9113; ADR-0004, ADR-0017): bytes from the transport go in through
 * [receive], bytes for it come out of [poll], what happened comes out of [nextEvent], and time (nanoseconds, any origin)
 * is a parameter. No coroutines, sockets or clocks.
 *
 * - Preface and SETTINGS (sections 3.4, 6.5): queued at construction; the peer's first frame must be SETTINGS; ours must
 *   be acknowledged within [Http2Settings.settingsAckTimeout] of being written or the connection ends with
 *   SETTINGS_TIMEOUT. A client opens streams at once, under the section 6.5.2 initial values of the server's settings
 *   (section 3.4); a server preface that has not arrived by [expectPeerPrefaceBy]'s deadline ends the connection with
 *   SETTINGS_TIMEOUT too (our SETTINGS cannot be acknowledged before it).
 * - Streams (section 5.1): the client opens odd streams with [openStream], the server answers with [sendHeaders]. Server
 *   push is never used: a client sends SETTINGS_ENABLE_PUSH = 0 and refuses PUSH_PROMISE.
 * - Field compression (section 4.3.1): a field list is HPACK-encoded when [poll] writes it, never when it is queued, so
 *   the encoder's state always follows the order on the wire; a list never written is dropped without touching it.
 * - Flow control (sections 5.2, 6.9): WINDOW_UPDATE goes out only when the driver reports with [consumed] that the
 *   application read the data, so what a connection holds stays within the connection window, and the memory behind it in
 *   proportion ([ContentQueue]: a DATA frame may be one byte long); [sendData] takes at most one frame's worth within both
 *   windows and never buffers beyond it. Connection window the peer gives back goes to the waiting writers in the order
 *   their DATA goes, below ([wakeBlocked]).
 * - Floods (section 10.5, threat model 3.23): field blocks are bounded in bytes, CONTINUATION frames and time before
 *   decoding; queued control frames, empty DATA frames, glitches and (on a server) the client's stream resets are bounded
 *   per connection; the driver never has more streams of the peer's than our SETTINGS_MAX_CONCURRENT_STREAMS, one the
 *   peer reset included until [release]: a request that finds them all taken waits here ([HeldRequest]).
 * - Order of output: control frames (PING answers first), stream credit, then field blocks, then DATA by RFC 9218 priority
 *   ([setPriority], [DataScheduler]). A stream's writer hands over one frame at a time, so when that frame is written and
 *   the writer still holds more ([H2Event.WindowAvailable]), the less urgent streams wait for its next frame, for at most
 *   [REFILL_GRACE_NANOS]: one connection's DATA follows priority instead of taking a frame of every stream in turn, and a
 *   writer that does not come back holds nobody up. RFC 7540 priorities are parsed and ignored (section 5.3.2).
 *
 * The driver's contract: drain [nextEvent] after every call; call [consumed] as the application reads; call [release]
 * for every stream once the application is done with it (both roles; unread content of a dropped stream is credited to
 * the connection then, or at once when the stream is reset); a server answers a [H2Event.HeadersReceived] with
 * `tooLarge` with 431 and a client fails that request; call [onTimeout] at [nextTimeout].
 */
internal class H2ConnectionCore(
    val role: Role,
    val settings: Http2Settings,
    now: Long,
    /** A server that accepts Extended CONNECT (RFC 8441 section 3): SETTINGS_ENABLE_CONNECT_PROTOCOL = 1 in our SETTINGS. */
    val enableConnectProtocol: Boolean = false,
) {
    internal val client = role == Role.CLIENT
    private val decoder = FrameDecoder(settings.maxFrameSize, rejectPriorityUpdate = client).also { it.altSvcFrames = client }

    // section 4.3.1: both tables start at 4096; our own value holds once the peer acknowledged it
    internal val hpackIn =
        HpackDecoder(
            H2.DEFAULT_HEADER_TABLE_SIZE,
            settings.maxHeaderListSize,
            maxStringLength =
                2 * settings.maxHeaderListSize,
        )
    internal val hpackOut = HpackEncoder(maxTableSize = H2.DEFAULT_HEADER_TABLE_SIZE)
    internal val block = HeaderBlockCollector(2 * settings.maxHeaderListSize, settings.maxContinuationFrames)
    internal val resets = TokenBucket(settings.resetBurst, settings.resetsPerSecond, now)
    private val glitches = TokenBucket(settings.glitchBurst, settings.glitchesPerSecond, now)

    // insertion order is the order each side opened its streams in: the resets a GOAWAY or a close reports (and the
    // engine retries) come out in that order on every platform, not in a hash table's
    internal val streams = LinkedHashMap<Int, H2Stream>()
    internal var peerStreams = 0 // the peer's streams the driver was told of and has not released: their handlers count toward our limit

    /**
     * The peer's streams that count toward our SETTINGS_MAX_CONCURRENT_STREAMS as it counts them (section 5.1.2), like
     * [localOpen]: not closed, or our END_STREAM still waits in the queue.
     */
    internal var peerOpen = 0

    /** Server: the streams whose requests wait for a handler to return ([HeldRequest]), in the order they came. */
    internal val held = LinkedHashSet<H2Stream>()

    /**
     * Our streams that count toward the peer's SETTINGS_MAX_CONCURRENT_STREAMS (section 5.1.2): those not closed, and those
     * closed here whose last frame still waits in the queue, since the peer has them open until our END_STREAM reaches it.
     */
    internal var localOpen = 0

    /**
     * Those of [localOpen] the driver released already: it counts them on top of the streams it holds until [H2Event.SlotFreed].
     */
    internal var releasedOpen = 0

    /**
     * Recently closed streams: true when we sent RST_STREAM or discarded them (late frames are ignored), false otherwise
     * (STREAM_CLOSED), a request dropped before its HEADERS were written included: once a later request closed that one
     * (section 5.1.1), the peer's DATA there is a stream error STREAM_CLOSED (section 6.1), its HEADERS a connection error
     * STREAM_CLOSED (section 5.1, "closed"), its PUSH_PROMISE a PROTOCOL_ERROR (section 6.6) and its PRIORITY with a
     * dependency on itself a stream error PROTOCOL_ERROR (RFC 7540 section 5.3.1), as on every stream closed without a
     * reset of ours.
     */
    internal val recentlyClosed = LinkedHashMap<Int, Boolean>()
    internal val recentlyClosedMax = maxOf(256, minOf(settings.maxConcurrentStreams, 4_096) * 2)

    /** The preface and our first SETTINGS: they go out before anything, even before the GOAWAY of an early error. */
    private val initial = ArrayDeque<ByteArray>()
    private var ourSettingsFrame: ByteArray? = null
    internal val pingAnswers = ArrayDeque<ByteArray>() // section 6.7: ahead of every other control frame
    internal val control = ArrayDeque<ByteArray>()

    internal var wroteSincePing = true

    /**
     * PRIORITY and PRIORITY_UPDATE frames the client may still send for free: [FREE_PRIORITY_SIGNALS] for each stream it opened, at
     * most [FREE_PRIORITY_SIGNALS_HELD] at once.
     */
    internal var freePrioritySignals = 0

    /** Tiny increments to the connection window the peer may still send for free ([TINY_CREDIT]), as [H2Stream.tinyAllowance]. */
    internal var connectionTinyAllowance = 1

    /** The [H2Stream.tinyAllowance] left of streams we forgot, as long as [recentlyClosed] remembers them. */
    internal val closedTinyAllowance = LinkedHashMap<Int, Int>()
    internal val creditReady = ArrayDeque<H2Stream>()
    internal val headerReady = ArrayDeque<H2Stream>()
    internal val dataReady = DataScheduler()

    /** [poll] stopped for a writer's next frame ([H2Stream.refillBy]) until this time; -1 when it did not. */
    private var refillWaitUntil = -1L
    internal val writers = LinkedHashSet<H2Stream>() // streams waiting for window

    /**
     * Connection window set aside for the writers told of it ([H2Event.WindowAvailable]) and not back yet, and their streams in
     * the order they were told: window that arrives goes to the streams in the [DataScheduler]'s order, not to whichever
     * writer is the first to come ([wakeBlocked]).
     */
    internal var granted = 0L
    internal val grants = LinkedHashSet<H2Stream>()

    /** When [poll] last took DATA of any stream: the peer gives window ([sendMovedAt]). */
    private var dataMovedAt = Long.MIN_VALUE

    /** Streams whose queued DATA frame lost its stream window to a smaller SETTINGS_INITIAL_WINDOW_SIZE and waits for it. */
    internal val stalled = LinkedHashSet<H2Stream>()
    private var partial: ByteArray? = null
    private var partialPos = 0
    private val events = ArrayDeque<H2Event>()

    // the peer's settings (section 6.5.2 initial values)
    internal var peerMaxConcurrent = Long.MAX_VALUE
    internal var peerInitialWindow = H2.DEFAULT_WINDOW.toLong()
    internal var peerMaxFrameSize = H2.MIN_MAX_FRAME_SIZE
    internal var peerMaxHeaderListSize = Long.MAX_VALUE

    /**
     * Server: the latest Priority Field Value of PRIORITY_UPDATEs for client streams still idle (RFC 9218 section 7), handed
     * to the request when it opens; with the active streams, never more than our SETTINGS_MAX_CONCURRENT_STREAMS (7.1).
     */
    internal val earlyPriority = LinkedHashMap<Int, String>()

    /** The peer sent SETTINGS_NO_RFC7540_PRIORITIES = 1: it uses no RFC 7540 priority signals (RFC 9218 section 2.1). */
    internal var peerNoRfc7540Priorities = false

    /** The peer's first SETTINGS were processed: SETTINGS_NO_RFC7540_PRIORITIES may not change any more (section 2.1). */
    internal var peerNoRfc7540PrioritiesFixed = false

    /** The peer allows Extended CONNECT (RFC 8441 section 3). */
    var peerEnableConnectProtocol: Boolean = false
        internal set

    /** The peer's SETTINGS_MAX_CONCURRENT_STREAMS, for the driver's pool. */
    val peerMaxConcurrentStreams: Long get() = peerMaxConcurrent

    internal var connSendWindow = H2.DEFAULT_WINDOW.toLong()
    internal var sendCredited = H2.DEFAULT_WINDOW.toLong() // the protocol's initial window plus the peer's connection credit
    private var queuedDataBytes = 0L // DATA payload taken by sendData, not yet written
    private var dataWritten = 0L
    internal val connRecv = RecvWindow(settings.initialConnectionWindow.toLong(), settings.maxConnectionWindow.toLong())

    /** The receive window streams start with: the protocol's 65 535 until our SETTINGS are acknowledged, if ours is smaller. */
    internal var recvInitialWindow = maxOf(H2.DEFAULT_WINDOW, settings.initialStreamWindow).toLong()

    private var prefaceLeft = if (client) 0 else H2.PREFACE.size
    private var peerSettingsSeen = false
    private var peerPrefaceDeadline = -1L
    private var peerPrefaceAt = -1L // when the peer's preface arrived

    /** The peer's connection preface (its first SETTINGS) arrived. */
    val peerPrefaceReceived: Boolean get() = peerSettingsSeen

    /** The connection ended because the peer's preface had not arrived by the [expectPeerPrefaceBy] deadline. */
    var peerPrefaceMissed: Boolean = false
        private set
    internal var settingsSentAt = -1L // when [poll] wrote our SETTINGS; -1 before
    internal var settingsUnacked = 1
    internal var rttNanos = 100_000_000L // until the SETTINGS acknowledgement measures it
    private var nextLocalId = if (client) 1 else 2
    internal var lastPeerStreamId = 0

    /** The largest of our streams whose HEADERS were written. */
    internal var lastLocalSent = 0
    internal var refusedInARow = 0

    /** The peer acknowledged the SETTINGS carrying our SETTINGS_MAX_CONCURRENT_STREAMS. */
    internal var concurrencyLimitAcknowledged = false
    internal var emptyDataInARow = 0
    private var lastNow = now // the latest time a caller gave, for work that a call without a time triggers

    // the field block being collected: its stream, kind and flags
    internal var blockStream = 0
    internal var blockPromised = 0
    internal var blockEndStream = false
    internal var blockDependency = -1
    internal var blockStartedAt = 0L
    internal var inBlock = false

    private var pingCounter = 0L
    internal val pingsOut = LinkedHashMap<Long, Long>()
    internal var gracefulPing = -1L
    private var gracefulDeadline = -1L

    internal var goAwayReceived = false
    internal var peerLastStreamId = H2.MAX_STREAM_ID

    /** The last stream ID of the GOAWAY we sent (MAX_STREAM_ID for the first phase of a graceful one), or -1. */
    internal var goAwaySentLastId = -1
    internal var closed = false
    private var closedReported = false

    /**
     * The connection ended with ENHANCE_YOUR_CALM because a field block took longer than `maxHeaderBlockTime`: a slow
     * peer, not a flood (the engine does not count it against the peer's address).
     */
    var slowFieldBlock: Boolean = false
        private set

    /** True once the connection ended (an error, a finished GOAWAY): nothing more is read, [poll] drains what is left. */
    val isClosed: Boolean get() = closed

    /** A stream we open can still get an identifier (section 5.1.1: identifiers cannot be reused). */
    val streamIdsLeft: Boolean get() = nextLocalId in 1..H2.MAX_STREAM_ID

    /** Moves the next identifier of our streams to [id] (a test hook: exhausting 2^30 identifiers takes too long). */
    internal fun nextStreamIdForTest(id: Int) {
        nextLocalId = id
    }

    /** Streams the core still holds (closed ones the driver has not released yet and [held] ones included). */
    val activeStreams: Int get() = streams.size

    init {
        // RFC 8441 section 3: the parameter tells a client what a server accepts; "Receipt of this parameter by a server
        // does not have any impact"
        require(!client || !enableConnectProtocol) { "only a server enables Extended CONNECT" }
        if (client) initial.addLast(H2.PREFACE)
        val ids = mutableListOf<Int>()
        val values = mutableListOf<Long>()

        fun put(
            id: Int,
            v: Long,
        ) {
            ids += id
            values += v
        }
        if (settings.headerTableSize != H2.DEFAULT_HEADER_TABLE_SIZE) put(SettingId.HEADER_TABLE_SIZE, settings.headerTableSize.toLong())
        if (client) put(SettingId.ENABLE_PUSH, 0)
        put(SettingId.MAX_CONCURRENT_STREAMS, settings.maxConcurrentStreams.toLong())
        put(SettingId.INITIAL_WINDOW_SIZE, settings.initialStreamWindow.toLong())
        if (settings.maxFrameSize != H2.MIN_MAX_FRAME_SIZE) put(SettingId.MAX_FRAME_SIZE, settings.maxFrameSize.toLong())
        put(SettingId.MAX_HEADER_LIST_SIZE, settings.maxHeaderListSize.toLong())
        // RFC 9218 section 2.1: a server says it ignores RFC 7540 priority signals. A client leaves the setting out (its
        // initial value 0): it sends those signals next to the Priority field until the server's SETTINGS say they are
        // ignored (section 2.1.1), and value 1 would declare that "they are not using HTTP/2 priority signals"
        if (!client) put(SettingId.NO_RFC7540_PRIORITIES, 1)
        // RFC 8441 section 3: sent once, in our first SETTINGS, and never taken back ("A sender MUST NOT send a
        // SETTINGS_ENABLE_CONNECT_PROTOCOL parameter with the value of 0 after previously sending a value of 1")
        if (enableConnectProtocol) put(SettingId.ENABLE_CONNECT_PROTOCOL, 1)
        val frame = FrameEncoder.settings(ids.toIntArray(), values.toLongArray())
        ourSettingsFrame = frame
        initial.addLast(frame)
        val raise = settings.initialConnectionWindow - H2.DEFAULT_WINDOW
        if (raise > 0) initial.addLast(FrameEncoder.windowUpdate(0, raise))
    }

    // ---------------------------------------------------------------------------------------------------------------
    // input

    /** Feeds bytes from the transport. Errors end the connection (a GOAWAY is queued and [H2Event.Closed] reported). */
    fun receive(
        buf: ByteArray,
        off: Int,
        len: Int,
        now: Long,
    ) {
        lastNow = now
        var p = off
        val end = off + len
        try {
            while (p < end && !closed) {
                if (prefaceLeft > 0) {
                    val at = H2.PREFACE.size - prefaceLeft
                    val n = minOf(prefaceLeft, end - p)
                    for (i in 0 until n) {
                        if (buf[p + i] !=
                            H2.PREFACE[at + i]
                        ) {
                            throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "invalid connection preface")
                        }
                    }
                    prefaceLeft -= n
                    p += n
                    continue
                }
                p +=
                    try {
                        decoder.feed(buf, p, end - p)
                    } catch (e: H2ConnectionError) {
                        // section 3.4: before the peer's SETTINGS anything but a malformed SETTINGS frame (section 6.5) is an
                        // invalid preface, a PROTOCOL_ERROR whatever else is wrong with the frame (an HTTP/1.1 "HTT" reads
                        // as a length above SETTINGS_MAX_FRAME_SIZE)
                        if (peerSettingsSeen || decoder.lastFrameType == FrameType.SETTINGS) throw e
                        throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "invalid connection preface: ${e.message}")
                    }
                val f =
                    try {
                        decoder.next()
                    } catch (e: H2StreamError) {
                        // a frame of another kind inside a field block (sections 6.2, 6.10) or before the peer's SETTINGS (section
                        // 3.4) is a connection error whatever is wrong with it
                        if (inBlock ||
                            !peerSettingsSeen
                        ) {
                            throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "invalid frame: ${e.message}")
                        }
                        streamError(e.streamId, e.code, e.message ?: "", now)
                        null
                    } ?: continue
                onFrame(f, now)
            }
        } catch (e: H2ConnectionError) {
            connectionError(e.code, e.message ?: "")
        }
    }

    private fun onFrame(
        f: Frame,
        now: Long,
    ) {
        if (!peerSettingsSeen) {
            // section 3.4: the peer's preface ends with a SETTINGS frame, its first frame
            if (f !is Frame.Settings || f.ack) throw H2ConnectionError(Http2ErrorCode.PROTOCOL_ERROR, "the first frame is not SETTINGS")
            peerSettingsSeen = true
            peerPrefaceAt = now
        }
        if (inBlock && (f !is Frame.Continuation || f.streamId != blockStream)) {
            // section 6.10: nothing may interleave a field block
            throw H2ConnectionError(
                Http2ErrorCode.PROTOCOL_ERROR,
                "frame type ${f::class.simpleName} inside the field block of stream $blockStream",
            )
        }
        // section 5.1: our stream is idle to the peer until its HEADERS are written, and "Receiving any frame other than
        // HEADERS or PRIORITY on a stream in this state MUST be treated as a connection error (Section 5.4.1) of type
        // PROTOCOL_ERROR"; the peer cannot open our streams with HEADERS either (section 5.1.1)
        // (frames of extensions are ignored where they make no sense, section 5.5: unknown types and ALTSVC, RFC 7838 section 4)
        if (f !is Frame.Priority && f !is Frame.Unknown && f !is Frame.AltSvc && f.streamId != 0 && notYetSent(f.streamId)) {
            throw H2ConnectionError(
                Http2ErrorCode.PROTOCOL_ERROR,
                "${f::class.simpleName} on stream ${f.streamId}, idle: its HEADERS were not sent",
            )
        }
        frameHook?.invoke(f)
        when (f) {
            is Frame.Data -> onData(f, now)
            is Frame.Headers -> startBlock(f.streamId, 0, f.endStream, f.dependency, f.fragment, f.endHeaders, now)
            is Frame.PushPromise -> onPushPromise(f, now)
            is Frame.Continuation -> onContinuation(f, now)
            is Frame.Priority -> onPriority(f, now)
            is Frame.RstStream -> onRstStream(f, now)
            is Frame.Settings -> onSettings(f, now)
            is Frame.Ping -> onPing(f, now)
            is Frame.GoAway -> onGoAway(f)
            is Frame.WindowUpdate -> onWindowUpdate(f, now)
            is Frame.PriorityUpdate -> onPriorityUpdate(f, now)
            is Frame.AltSvc -> onAltSvc(f, now)
            is Frame.Unknown -> glitch(now, "unknown frame type ${f.type}") // section 5.5: ignored, but not for free
        }
    }

    internal fun peerInitiated(id: Int): Boolean = (id and 1 == 1) == !client

    /**
     * Our stream whose HEADERS are still queued, or that was dropped before they were written, and that no later stream of
     * ours closed (section 5.1.1): idle to the peer (section 5.1). One a later stream closed is closed to the peer, whether
     * or not the driver released it yet.
     */
    internal fun notYetSent(id: Int): Boolean = streams[id]?.let { it.local && !it.headersSent } == true && isIdle(id)

    /**
     * Idle (section 5.1): never used by its initiator yet. Ours are used once their HEADERS are written: one we opened and
     * dropped before that stays idle to the peer until a later one of ours goes out. Section 5.1.1: "When a stream
     * transitions out of the "idle" state, all streams in the "idle" state that might have been opened by the peer with a
     * lower-valued stream identifier immediately transition to "closed"", and a PUSH_PROMISE takes the promised stream
     * out of idle (to "reserved (remote)"), so [lastPeerStreamId] follows the promised streams too.
     */
    internal fun isIdle(id: Int): Boolean = if (peerInitiated(id)) id > lastPeerStreamId else id > lastLocalSent

    /**
     * Whether the peer's SETTINGS frames (ACKs not counted) began: the first is its preface (section 3.4), which takes no
     * glitch; every later one takes one.
     */
    internal var peerPrefaceSettingsTaken = false

    /** Glitches counted so far (a test hook). */
    internal var glitchesTaken = 0

    /** Section 10.5: legal but suspicious when frequent; an empty glitch budget ends the connection (nghttp2's glitch limit). */
    internal fun glitch(
        now: Long,
        what: String,
    ) {
        glitchesTaken++
        if (!glitches.take(
                now,
            )
        ) {
            calm("too many glitches (last: $what): above ${settings.glitchesPerSecond}/s, burst ${settings.glitchBurst}")
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // the driver's actions

    /**
     * Opens a client stream with [fields] (section 8.3.1 pseudo-header fields first, already validated by the caller) and
     * returns its identifier. A SETTINGS that lowers the peer's limit before the stream's HEADERS are written may still drop
     * it as not processed ([dropUnsentAboveLimit]). Throws [H2StreamLimit] at the peer's SETTINGS_MAX_CONCURRENT_STREAMS
     * ([localOpen]), [H2ConnectionUnusable] after a GOAWAY or the last identifier, [H2HeaderListTooLarge] above the peer's
     * SETTINGS_MAX_HEADER_LIST_SIZE.
     * Fields named in [neverIndexed] are encoded as literals never indexed (RFC 7541 section 6.2.3).
     */
    fun openStream(
        fields: List<Pair<String, String>>,
        endStream: Boolean,
        urgency: Int = 3,
        incremental: Boolean = false,
        neverIndexed: Set<String> = emptySet(),
    ): Int {
        require(urgency in 0..7) { "urgency must be 0..7" }
        check(client) { "only a client opens streams" }
        if (closed || goAwayReceived || goAwaySentLastId >= 0) throw H2ConnectionUnusable("the connection is going away")
        if (nextLocalId > H2.MAX_STREAM_ID || nextLocalId < 0) throw H2ConnectionUnusable("stream identifiers exhausted (section 5.1.1)")
        if (localOpen >= peerMaxConcurrent) throw H2StreamLimit("the peer allows $peerMaxConcurrent concurrent streams")
        val wire = fields.withOctetValues() // measured, indexed and sent as octets
        checkListSize(wire)
        val id = nextLocalId
        nextLocalId += 2
        val s =
            H2Stream(
                id,
                local = true,
                state = if (endStream) StreamState.HALF_CLOSED_LOCAL else StreamState.OPEN,
                sendWindow = peerInitialWindow,
                recv = RecvWindow(recvInitialWindow, settings.maxStreamWindow.toLong()),
            )
        s.tunnel = isConnect(fields)
        s.urgency = urgency
        s.incremental = incremental
        streams[id] = s
        localOpen++
        enqueue(s, OutItem.Fields(wire, endStream, neverIndexed))
        return id
    }

    /**
     * Sends a field section on [streamId]: a response, an interim response or trailers ([endStream] true for trailers).
     * Fields named in [neverIndexed] are encoded as literals never indexed (RFC 7541 section 6.2.3).
     */
    fun sendHeaders(
        streamId: Int,
        fields: List<Pair<String, String>>,
        endStream: Boolean,
        neverIndexed: Set<String> = emptySet(),
    ) {
        val s = streams[streamId] ?: throw IllegalStateException("stream $streamId is closed")
        check(canSend(s)) { "stream $streamId cannot send" }
        val wire = fields.withOctetValues()
        checkListSize(wire)
        enqueue(s, OutItem.Fields(wire, endStream, neverIndexed))
        if (endStream) localEnded(s)
    }

    /**
     * A server's ALTSVC frame (RFC 7838 section 4) on [streamId], a request stream it can still send on: [value] (an
     * `Alt-Svc` field value of ASCII characters) applies to the origin of that stream, so the Origin field is empty. Section
     * 3: "When using HTTP/2 (RFC 7540), servers SHOULD instead send an ALTSVC frame". It is queued with the control frames,
     * ahead of the stream's next field block. Throws IllegalStateException on a client or a stream that cannot send, and
     * IllegalArgumentException for a value that is not ASCII or does not fit one frame of the peer's size.
     */
    fun sendAltSvc(
        streamId: Int,
        value: String,
    ) {
        check(!client) { "ALTSVC is sent by servers only (RFC 7838 section 4)" }
        val s = streams[streamId] ?: throw IllegalStateException("stream $streamId is closed")
        check(canSend(s)) { "stream $streamId cannot send" }
        require(value.all { it.code in 0x20..0x7e }) { "an Alt-Svc value is visible ASCII" }
        require(2 + value.length <= peerMaxFrameSize) { "an ALTSVC frame of ${2 + value.length} bytes exceeds the peer's frame size" }
        queueControl(FrameEncoder.altSvc(streamId, "", value))
    }

    /**
     * Sends up to [len] bytes of [buf] as DATA on [streamId] and returns how many were taken: at most one frame, within the
     * connection and stream windows (sections 5.2, 6.9.1); 0 while a DATA frame of this stream waits for [poll] or no
     * window is left ([H2Event.WindowAvailable] follows). [endStream] applies only when all [len] bytes were taken.
     */
    fun sendData(
        streamId: Int,
        buf: ByteArray,
        off: Int,
        len: Int,
        endStream: Boolean,
    ): Int = sendData(streamId, len, endStream) { frame, at, n -> buf.copyInto(frame, at, off, off + n) }

    /**
     * [sendData] of the [len] bytes that [write] has: it is called at most once, before this returns, and puts the first `n`
     * of them (the number returned) into the DATA frame `frame` from `at` on. It keeps no reference to the frame.
     */
    fun sendData(
        streamId: Int,
        len: Int,
        endStream: Boolean,
        write: (frame: ByteArray, at: Int, n: Int) -> Unit,
    ): Int {
        val s = streams[streamId] ?: throw IllegalStateException("stream $streamId is closed")
        check(canSend(s)) { "stream $streamId cannot send" }
        if (s.dataQueued) {
            want(s, len)
            return 0
        }
        // what is set aside for other writers that were told of it is theirs
        val connection = connSendWindow - granted + s.grant
        val n = minOf(len.toLong(), connection, s.sendWindow, H2.MIN_MAX_FRAME_SIZE.toLong()).toInt().coerceAtLeast(0)
        ungrant(s)
        if (n == 0 && len > 0) {
            // no window: the writer hands nothing over now, so the less urgent streams' frames must not wait for it
            s.refillBy = -1
            dataReady.remove(s)
            want(s, len)
            tryWake(s)
            return 0
        }
        val end = endStream && n == len
        val frame = FrameEncoder.dataFrame(streamId, n, end)
        write(frame, H2.FRAME_HEADER_SIZE, n)
        connSendWindow -= n
        s.sendWindow -= n
        queuedDataBytes += n
        enqueue(s, OutItem.Data(frame, n))
        s.dataQueued = true
        if (n < len) want(s, len - n)
        if (end) localEnded(s)
        tryWake(s) // it waits for its frame now, if at all; what was set aside and not needed goes on
        return n
    }

    /**
     * Ends our side of [streamId] with an empty DATA frame carrying END_STREAM, for a body whose end is known only after its
     * last bytes went out; an empty frame needs no window (section 6.9.1), so a body that used the window up exactly still
     * ends. Returns false while a DATA frame of the stream waits for [poll] (one at a time): call again once [poll] wrote it.
     */
    fun endStream(streamId: Int): Boolean {
        val s = streams[streamId] ?: throw IllegalStateException("stream $streamId is closed")
        check(canSend(s)) { "stream $streamId cannot send" }
        if (s.dataQueued) return false
        enqueue(s, OutItem.Data(FrameEncoder.data(streamId, EMPTY, 0, 0, true), 0))
        s.dataQueued = true
        localEnded(s)
        return true
    }

    /** Whether a DATA frame of [streamId] waits for [poll]: [sendData] and [endStream] take nothing until it is written. */
    fun hasQueuedData(streamId: Int): Boolean = streams[streamId]?.dataQueued == true

    /**
     * When the sending of [streamId]'s DATA last moved, the peer holding nothing back (on the clock of [poll];
     * [Long.MIN_VALUE] before that and for a stream that is gone): [poll] took a DATA frame of it, or it had one that both
     * windows allow and [poll] was asked for more, so the transport took what was handed out before, the frames of the
     * streams that go first ([DataScheduler]) among it; or it waited for connection window, and DATA of the streams that get
     * it first was written. A driver bounds the wait for a peer from here on: time a stream waits for its turn on a
     * connection that moves is no stall of the peer's.
     */
    fun sendMovedAt(streamId: Int): Long {
        val s = streams[streamId] ?: return Long.MIN_VALUE
        return if (s.awaitsConnection) maxOf(s.movedAt, dataMovedAt) else s.movedAt
    }

    /** Whether frames of [streamId] still wait in the queue for [poll] (its END_STREAM among them, after [endStream]). */
    fun hasQueued(streamId: Int): Boolean = streams[streamId]?.out?.isNotEmpty() == true

    /** The application read [n] bytes of [streamId]: credit goes back to the peer (WINDOW_UPDATE) when due. */
    fun consumed(
        streamId: Int,
        n: Long,
        now: Long,
    ) {
        lastNow = now
        if (n <= 0 || closed) return
        val s = streams[streamId] ?: return // a dropped stream's content was credited when it was dropped
        val k = minOf(n, s.unconsumed)
        if (k <= 0) return
        s.unconsumed -= k
        credit(s, k, now)
    }

    /**
     * Resets [streamId] with [code] (the application cancelled it). A stream whose field section was never written is idle
     * to the peer: it is dropped without a RST_STREAM (section 6.4; a later stream closes it, section 5.1.1) and reported
     * as not processed. A stream already closed (the peer reset it, or it ended both ways) gets nothing (sections 5.1, 5.4.2).
     * [causedByPeer]: the driver found an error of the peer's on the stream (a malformed message, section 8.1.1), which
     * takes from the glitch budget as the core's own stream errors do (MadeYouReset, CVE-2025-8671). A server's NO_ERROR
     * reset of a stream whose complete response is still queued goes out after that response (section 8.1, as [release]).
     */
    fun reset(
        streamId: Int,
        code: Http2ErrorCode,
        now: Long,
        causedByPeer: Boolean = false,
    ) {
        if (closed) return
        val s = streams[streamId]
        if (s != null && s.local && !s.headersSent) {
            if (s.state != StreamState.CLOSED) dropUnsent(s, code)
            return
        }
        if (isIdle(streamId) && s == null) return // section 6.4: never on an idle stream
        // section 5.1: nothing but PRIORITY on a closed stream, and section 5.4.2: no RST_STREAM in answer to the peer's
        if (s?.state == StreamState.CLOSED || (s == null && streamId in recentlyClosed)) return
        if (code == Http2ErrorCode.NO_ERROR && s != null && !s.local && s.state == StreamState.HALF_CLOSED_LOCAL && s.out.isNotEmpty()) {
            // section 8.1: a server asks the client to stop "after sending a complete response": the response's frames still
            // queued (its END_STREAM) go out first, then the reset, as for [release]; a reset now would drop them (section
            // 5.4.2), and the client would see the stream stopped without the response's end
            s.stopPeerAfterFlush = true
            return
        }
        try {
            resetStream(streamId, code, now, causedByPeer)
        } catch (e: H2ConnectionError) {
            connectionError(e.code, e.message ?: "") // the peer's error emptied the glitch budget: a driver's call never throws it
        }
    }

    /**
     * The driver is done with [streamId] (a server's handler returned; a client read or abandoned the response): it stops
     * counting toward our concurrency limit, and content the application never read is credited to the connection. A
     * request still open after its complete response is stopped with RST_STREAM NO_ERROR once that response is written
     * (section 8.1).
     */
    fun release(streamId: Int) {
        val s = streams[streamId] ?: return
        s.released = true
        if (!s.local) refusedInARow = 0
        dropUnconsumed(s)
        if (!s.local && s.state == StreamState.HALF_CLOSED_LOCAL) {
            // section 8.1: the response is complete and nobody reads the rest of the request: the server asks the client to
            // stop with RST_STREAM NO_ERROR once the response's frames are out (Go's server.go wroteFrame does the same)
            if (s.out.isEmpty()) resetStream(s.id, Http2ErrorCode.NO_ERROR, lastNow, causedByPeer = false) else s.stopPeerAfterFlush = true
            return
        }
        if (s.state == StreamState.CLOSED && s.out.isEmpty()) return removeStream(s) // else once its last frame is written
        if (s.local && !s.releasedOpen) {
            s.releasedOpen = true
            releasedOpen++
        }
    }

    /** Sends a PING (section 6.7) and returns its payload; [H2Event.PingAck] reports the answer. */
    fun ping(now: Long): Long {
        val payload = ++pingCounter
        if (pingsOut.size >= MAX_PINGS_OUT) {
            // the oldest unanswered PING is forgotten, never the one of a graceful GOAWAY
            pingsOut.keys.firstOrNull { it != gracefulPing }?.let { pingsOut.remove(it) }
        }
        pingsOut[payload] = now
        queueControl(FrameEncoder.ping(false, payload))
        return payload
    }

    /**
     * Sends GOAWAY (section 6.8). [graceful]: first with the largest stream identifier and a PING, then, when the PING is
     * answered (a round trip later, so streams the peer opened meanwhile are counted) or after
     * [Http2Settings.settingsAckTimeout] at the latest, with the last stream we accepted. Otherwise at once with the last
     * stream we accepted; an error [code] also closes the connection.
     */
    fun goAway(
        code: Http2ErrorCode,
        debug: ByteArray,
        graceful: Boolean,
        now: Long,
    ) {
        if (closed) return
        if (code != Http2ErrorCode.NO_ERROR) return connectionError(code, debug.decodeToString())
        // a graceful GOAWAY after one of ours changes nothing: a two-step one in progress keeps its second step for when
        // its PING returns (a second call must not collapse it and cut the streams that crossed the first GOAWAY)
        if (graceful && goAwaySentLastId >= 0) return
        if (graceful) {
            sendGoAway(H2.MAX_STREAM_ID, code, debug)
            if (closed) return // the control queue was full: ENHANCE_YOUR_CALM went out instead
            gracefulPing = ping(now)
            gracefulDeadline = deadlineAfter(now, settings.settingsAckTimeout.inWholeNanoseconds)
        } else {
            sendGoAway(lastPeerStreamId, code, debug)
            maybeFinished()
        }
    }

    // ---------------------------------------------------------------------------------------------------------------
    // output, time, events

    /** Writes pending bytes into [out] from [off] at [now]; returns how many. A field block is never interleaved with other frames. */
    fun poll(
        out: ByteArray,
        off: Int,
        now: Long,
    ): Int {
        lastNow = now
        if (handedOut) {
            // asked again: the transport took what the last call returned
            handedOut = false
            dataReady.forEach { s ->
                val head = s.out.firstOrNull()
                if (head is OutItem.Data && writable(s, head)) s.movedAt = now
            }
        }
        var p = off
        while (p < out.size) {
            val cur = partial ?: nextFrame(now) ?: break
            val n = minOf(cur.size - partialPos, out.size - p)
            cur.copyInto(out, p, partialPos, partialPos + n)
            p += n
            partialPos += n
            if (partialPos == cur.size) {
                endOf(cur)?.let { endsHandedOut.addLast(it) }
                partial = null
                partialPos = 0
            } else {
                partial = cur
            }
        }
        handedOut = p > off
        return p - off
    }

    /** Server: the streams whose last frame [poll] has handed out to its last byte; the driver takes them off. */
    val endsHandedOut = ArrayDeque<Int>()

    /** Server: the stream whose last frame [poll] has handed out in part: the rest follows, whatever happens to the stream. */
    val endBegun: Int? get() = partial?.let(::endOf)

    /** The stream that [frame] of a server's, DATA or a field block, ends (END_STREAM is the same bit in both); else null. */
    private fun endOf(frame: ByteArray): Int? {
        if (client || frame[3].toInt() !in 0x0..0x1 || frame[4].toInt() and 0x1 == 0) return null
        return (5..8).fold(0) { id, i -> (id shl 8) or (frame[i].toInt() and 0xff) }
    }

    /** The last [poll] returned output. */
    private var handedOut = false

    /**
     * True when [poll] has something to write. A driver's writer sleeps while this is false and polls while it is true, so
     * the two agree: once [poll] returned 0 this is false until something new is queued. After the connection's end only
     * what [poll] still writes then counts (a frame under way, the preface, control frames: the last GOAWAY), never a
     * stream's credit, field block or DATA.
     */
    val wantsWrite: Boolean
        get() {
            if (partial != null || initial.isNotEmpty() || pingAnswers.isNotEmpty() || control.isNotEmpty()) return true
            if (closed) return false
            return creditReady.isNotEmpty() || headerReady.isNotEmpty() || nextData(lastNow) != null
        }

    /**
     * Ends the connection with SETTINGS_TIMEOUT (RFC 9113 section 6.5.3) when the peer's preface (section 3.4: its SETTINGS,
     * the first frame it sends) has not arrived by [deadline] (nanoseconds, the clock of [onTimeout]). A client sends its
     * requests without waiting for the server's preface (section 3.4: "clients are permitted to send additional frames to
     * the server immediately after sending the client connection preface"), so this bounds how long they wait for a server
     * that never answers. Our SETTINGS are not acknowledged before the peer's preface either.
     */
    fun expectPeerPrefaceBy(deadline: Long) {
        if (!peerSettingsSeen) peerPrefaceDeadline = deadline
    }

    /**
     * When our SETTINGS must have been acknowledged (section 6.5.3), or null. With a deadline for the peer's preface
     * ([expectPeerPrefaceBy]) the acknowledgement is not awaited before that preface (the peer acknowledges only after
     * it, section 3.4) and its time counts from the preface on: a peer that never answers is the preface deadline's, not
     * this one's.
     */
    private fun settingsAckDeadline(): Long? {
        if (settingsUnacked <= 0 || settingsSentAt < 0) return null
        val timeout = settings.settingsAckTimeout.inWholeNanoseconds
        val from =
            when {
                peerPrefaceDeadline < 0 -> settingsSentAt
                !peerSettingsSeen -> return null
                else -> maxOf(settingsSentAt, peerPrefaceAt)
            }
        return deadlineAfter(from, timeout).takeIf { it != Long.MAX_VALUE } // an infinite timeout: no deadline
    }

    /**
     * The next deadline (nanoseconds) for [onTimeout], or null. A driver's timer sleeps until it, so [onTimeout] at or
     * after it always moves it: no deadline it reports is still at or before that call's time afterwards. A deadline that
     * does not fit the clock (an infinite or very long time in the settings) is none.
     */
    fun nextTimeout(): Long? {
        if (closed) return null
        var t: Long? = null

        fun at(v: Long) {
            if (v == Long.MAX_VALUE) return
            t = t?.let { minOf(it, v) } ?: v
        }
        settingsAckDeadline()?.let { at(it) }
        if (!peerSettingsSeen && peerPrefaceDeadline >= 0) at(peerPrefaceDeadline)
        if (inBlock) at(deadlineAfter(blockStartedAt, settings.maxHeaderBlockTime.inWholeNanoseconds))
        if (gracefulPing >= 0) at(gracefulDeadline)
        if (refillWaitUntil >= 0) at(refillWaitUntil)
        if (dataReady.anyWaiting) grants.firstOrNull()?.let { at(it.grantUntil) }
        return t
    }

    fun onTimeout(now: Long) {
        lastNow = now
        if (closed) return
        // the moment a writer had to hand over its next frame is over: the streams behind it go on. A look at what to write
        // ends the wait as well, but only when it comes as far as the DATA, and a driver's timer does not wait for its writer
        if (refillWaitUntil in 0..now) nextData(now)
        wakeBlocked() // likewise for the window set aside for a writer that did not come
        if (!peerSettingsSeen && peerPrefaceDeadline >= 0 && now >= peerPrefaceDeadline) {
            peerPrefaceMissed = true
            return connectionError(Http2ErrorCode.SETTINGS_TIMEOUT, "no connection preface (SETTINGS) from the peer in time")
        }
        if (settingsAckDeadline()?.let { now >= it } == true) {
            return connectionError(Http2ErrorCode.SETTINGS_TIMEOUT, "SETTINGS not acknowledged within ${settings.settingsAckTimeout}")
        }
        if (inBlock && now - blockStartedAt >= settings.maxHeaderBlockTime.inWholeNanoseconds) {
            slowFieldBlock = true
            return connectionError(Http2ErrorCode.ENHANCE_YOUR_CALM, "field block not finished within ${settings.maxHeaderBlockTime}")
        }
        if (gracefulPing >= 0 && gracefulDeadline != Long.MAX_VALUE && now >= gracefulDeadline) finishGracefulGoAway()
    }

    fun nextEvent(): H2Event? = events.removeFirstOrNull()

    /** Called with each frame of the peer as it reaches its handler (a test hook: the fuzz targets' reach counters). */
    internal var frameHook: ((Frame) -> Unit)? = null

    /** Bytes of the field block being collected (a test hook for the CONTINUATION limits). */
    internal val blockBufferCapacity: Int get() = block.capacity

    /** The connection send window plus the DATA queued but not written (a test hook: dropped DATA must give its window back). */
    internal val connectionSendWindowAccounted: Long get() = connSendWindow + queuedDataBytes

    /** [streamId]'s queued DATA waits for window (a test hook). */
    internal fun stalls(streamId: Int): Boolean = stalled.any { it.id == streamId }

    /** The DATA counted as queued is exactly the DATA in the streams' queues charged to the connection (a test hook). */
    internal val queuedDataAccounted: Boolean
        get() =
            queuedDataBytes ==
                streams.values.sumOf { s -> s.out.sumOf { if (it is OutItem.Data && it.connCharged) it.length.toLong() else 0L } }

    /** No queued DATA frame holds connection window while it cannot be written (a test hook, at a quiescent point). */
    internal val noIdleConnectionCharge: Boolean
        get() = streams.values.all { s -> s.out.none { it is OutItem.Data && it.connCharged && !(it.streamCharged || s.sendWindow > 0) } }

    /** Send-window conservation (a fuzz invariant): credit granted = window left + DATA queued + DATA written. */
    internal val sendWindowConserved: Boolean get() = sendCredited == connSendWindow + queuedDataBytes + dataWritten

    /** A frame is partly written: [poll] finishes it before anything else (a test hook). */
    internal val writingFrame: Boolean get() = partial != null

    /** Control frames waiting for [poll] (bounded by `maxControlFramesQueued`). */
    internal val controlQueued: Int get() = control.size + pingAnswers.size

    /** Bytes of the control frames waiting for [poll] (a test hook: what a flood that does not read makes us hold). */
    internal val controlQueuedBytes: Long get() = control.sumOf { it.size.toLong() } + pingAnswers.sumOf { it.size.toLong() }

    // ---------------------------------------------------------------------------------------------------------------
    // internals

    internal fun emit(e: H2Event) {
        if (!closedReported) events.addLast(e) // nothing after Closed
    }

    internal fun canSend(s: H2Stream): Boolean = s.state == StreamState.OPEN || s.state == StreamState.HALF_CLOSED_REMOTE

    /**
     * RFC 9113 section 6.9.2, "all stream flow-control windows that it maintains": a stream not closed (a half-closed (local)
     * one too), or a closed one whose last DATA is still queued.
     */
    internal fun maintainsSendWindow(s: H2Stream): Boolean = s.state != StreamState.CLOSED || s.out.any { it is OutItem.Data }

    /** A CONNECT request (RFC 9113 section 8.5): its stream carries a tunnel ([H2Stream.tunnel]). */
    internal fun isConnect(fields: List<Pair<String, String>>): Boolean {
        for ((n, v) in fields) {
            if (n == ":method") return v == "CONNECT"
            if (!n.startsWith(':')) break
        }
        return false
    }

    private fun checkListSize(fields: List<Pair<String, String>>) {
        var size = 0L
        for ((n, v) in fields) size += entrySize(n, v)
        if (size > peerMaxHeaderListSize) throw H2HeaderListTooLarge("field section of $size bytes above the peer's $peerMaxHeaderListSize")
    }

    private fun enqueue(
        s: H2Stream,
        item: OutItem,
    ) {
        s.out.addLast(item)
        schedule(s)
    }

    private fun schedule(s: H2Stream) {
        if (s.out.isEmpty()) return
        if (s.out.first() is OutItem.Data) {
            dataReady.add(s)
        } else if (!s.scheduled) {
            s.scheduled = true
            headerReady.addLast(s)
        }
    }

    /**
     * The stream whose DATA frame goes next by priority, or null when there is none, or when the scheduler's choice is a
     * stream whose writer is about to hand over its next frame ([H2Stream.refillBy] still ahead of [now]): [poll] then
     * waits for that frame. Streams that cannot send any more, and writers that missed their moment, leave the set here.
     */
    private fun nextData(now: Long): H2Stream? {
        while (true) {
            val s = dataReady.next() ?: break
            val head = s.out.firstOrNull()
            if (head is OutItem.Data) {
                if (!writable(s, head)) {
                    // section 6.9.2: nothing until a WINDOW_UPDATE makes the window positive again (see unstall); meanwhile
                    // the frame holds no connection window, which the other streams can use
                    dataReady.remove(s)
                    stalled += s
                    releaseConnectionCharge(head)
                    wakeBlocked()
                    continue
                }
                refillWaitUntil = -1
                return s
            }
            if (now < s.refillBy && canSend(s)) { // only its field block, which goes first, may be queued
                refillWaitUntil = s.refillBy
                return null
            }
            s.refillBy = -1
            dataReady.remove(s)
            wakeBlocked() // the turn of a stream that waits for connection window may have come
        }
        refillWaitUntil = -1
        return null
    }

    /**
     * Client: sends the new priority of [streamId], our request, as the server can use it (RFC 9218 section 2.1.1): a
     * PRIORITY_UPDATE (section 7.1) with Priority Field Value [value] unless the server's SETTINGS left
     * SETTINGS_NO_RFC7540_PRIORITIES at 0 ("it SHOULD stop sending PRIORITY_UPDATE frames"), and an RFC 7540 PRIORITY
     * frame with the weight of [urgency] unless those SETTINGS said 1 (before them "the client SHOULD send both"). True
     * when a signal went; false when the stream can receive nothing more (§7.1: the frame refers to a stream "where data
     * might still be received") or the connection is ending.
     */
    fun priorityUpdate(
        streamId: Int,
        value: String,
        urgency: Int,
    ): Boolean {
        check(client) { "only a client sends PRIORITY_UPDATE" }
        require(urgency in 0..7) { "urgency must be 0..7" }
        if (closed || goAwaySentLastId >= 0) return false
        val s = streams[streamId] ?: return false
        if (s.state != StreamState.OPEN && s.state != StreamState.HALF_CLOSED_LOCAL) return false
        if (!peerSettingsSeen || peerNoRfc7540Priorities) queueControl(FrameEncoder.priorityUpdate(streamId, value))
        if (!peerNoRfc7540Priorities) queueControl(FrameEncoder.priority(streamId, 0, rfc7540Weight(urgency)))
        return !closed
    }

    /**
     * Sets the RFC 9218 priority the DATA of [streamId] is sent with ([DataScheduler]): [urgency] 0 (most urgent) to 7,
     * [incremental] to share bandwidth with the other incremental streams of its urgency. Streams start at urgency 3, not
     * incremental (section 4). Ignored for a stream that is gone.
     */

    /** Whether stream [streamId] gets the tunnel share of the DATA ([H2Stream.tunnel], RFC 9218 section 10.1). */
    fun isTunnel(streamId: Int): Boolean = streams[streamId]?.tunnel == true

    fun setPriority(
        streamId: Int,
        urgency: Int,
        incremental: Boolean,
    ) {
        require(urgency in 0..7) { "urgency must be 0..7" }
        val s = streams[streamId] ?: return
        s.urgency = urgency
        s.incremental = incremental
        wakeBlocked() // the order changed
    }

    /** The next whole frame (or field block) to write; field lists are HPACK-encoded here, in wire order (section 4.3.1). */
    private fun nextFrame(now: Long): ByteArray? {
        initial.removeFirstOrNull()?.let {
            if (it === ourSettingsFrame) settingsSentAt = now // the acknowledgement deadline and the RTT count from here
            return it
        }
        pingAnswers.removeFirstOrNull()?.let { return it }
        control.removeFirstOrNull()?.let { return it }
        if (closed) return null
        while (true) {
            val s = creditReady.removeFirstOrNull() ?: break
            val inc = s.pendingCredit
            s.pendingCredit = 0
            if (inc > 0 && s.state != StreamState.CLOSED &&
                s.state != StreamState.HALF_CLOSED_REMOTE
            ) {
                return FrameEncoder.windowUpdate(s.id, inc.toInt())
            }
        }
        var s: H2Stream
        while (true) {
            val h = headerReady.removeFirstOrNull()
            if (h == null) {
                s = nextData(now) ?: return null
                dataReady.remove(s)
                dataReady.onServed(s)
                break
            }
            h.scheduled = false
            // a stream whose queue was dropped (a reset) leaves its slot empty; one whose DATA came first is the data's
            if (h.out.firstOrNull() is OutItem.Fields) {
                s = h
                break
            }
            schedule(h)
        }
        val frame =
            when (val item = s.out.removeFirst()) {
                is OutItem.Fields -> {
                    // RFC 9218 section 2.1.1: a request head carries an RFC 7540 signal until the server said it ignores them
                    val signal = client && !s.headersSent && !peerNoRfc7540Priorities
                    encodeBlock(s.id, item, if (signal) rfc7540Weight(s.urgency) else 0)
                }

                is OutItem.Data -> {
                    s.movedAt = now
                    if (item.length > 0) dataMovedAt = now
                    if (item.charged) {
                        queuedDataBytes -= item.length
                        dataWritten += item.length
                        item.frame
                    } else {
                        chargeAgain(s, item)
                    }
                }
            }
        if (frame[3].toInt() == 0x1) {
            s.headersSent = true // HEADERS: the stream left the idle state for the peer
            if (s.local) lastLocalSent = maxOf(lastLocalSent, s.id)
        }
        if (frame[3].toInt() <= 0x1) wroteSincePing = true // DATA or HEADERS
        if (frame[3].toInt() == 0x0) {
            connectionTinyAllowance = minOf(connectionTinyAllowance + 1, TINY_CREDITS_HELD)
            s.tinyAllowance = minOf(s.tinyAllowance + 1, TINY_CREDITS_HELD)
        }
        if (frame[3].toInt() == 0x0 && s.out.none { it is OutItem.Data }) {
            s.dataQueued = false
            file(s)
        }
        schedule(s)
        wakeBlocked() // the turn moved on, whether the stream has more queued or not
        if (s.stopPeerAfterFlush && s.out.isEmpty()) {
            s.stopPeerAfterFlush = false
            // the client ended its side meanwhile, or the reset of [release] (section 8.1) goes out now, after the response
            if (s.state == StreamState.HALF_CLOSED_LOCAL) resetStream(s.id, Http2ErrorCode.NO_ERROR, now, causedByPeer = false)
        }
        uncount(s)
        if (s.state == StreamState.CLOSED && s.out.isEmpty() && s.released) removeStream(s)
        return frame
    }

    /** HEADERS and CONTINUATION frames of one field block in one array, so they are written back to back (section 4.3). */
    private fun encodeBlock(
        id: Int,
        item: OutItem.Fields,
        /** The RFC 7540 weight of a PRIORITY flag (dependency 0, not exclusive), 0 for none. */
        weight: Int,
    ): ByteArray {
        val encoded = hpackOut.encode(item.fields, item.neverIndexed)
        val max = minOf(peerMaxFrameSize, H2.MIN_MAX_FRAME_SIZE)
        val firstMax = max - (if (weight > 0) 5 else 0) // the priority fields count toward the frame's payload
        val first = encoded.copyOfRange(0, minOf(firstMax, encoded.size))
        var out =
            if (weight > 0) {
                FrameEncoder.headers(id, first, item.endStream, encoded.size <= firstMax, dependency = 0, weight = weight)
            } else {
                FrameEncoder.headers(id, first, item.endStream, encoded.size <= firstMax)
            }
        var at = firstMax
        while (at < encoded.size) {
            val end = minOf(at + max, encoded.size)
            out += FrameEncoder.continuation(id, encoded.copyOfRange(at, end), end == encoded.size)
            at = end
        }
        return out
    }

    internal fun queueControl(frame: ByteArray) {
        if (closed) return
        // CVE-2019-9512/9515: a peer that makes us answer without reading our answers must not grow this queue; called from the
        // driver's actions too, so this ends the connection instead of throwing
        if (controlQueued >= settings.maxControlFramesQueued) {
            return connectionError(Http2ErrorCode.ENHANCE_YOUR_CALM, "more than ${settings.maxControlFramesQueued} control frames queued")
        }
        control.addLast(frame)
    }

    /**
     * Whether [item], the queued DATA frame at the head of [s], can be written now: each window it was not charged to is
     * positive (section 6.9.2: no flow-controlled frame "until it receives WINDOW_UPDATE frames that cause the
     * flow-control window to become positive").
     */
    private fun writable(
        s: H2Stream,
        item: OutItem.Data,
    ): Boolean = (item.streamCharged || s.sendWindow > 0) && (item.connCharged || connSendWindow > 0)

    /** [item] waits ([stalled]): the connection window it holds goes back to the other streams until it is written. */
    private fun releaseConnectionCharge(item: OutItem.Data) {
        if (!item.connCharged || item.length == 0) return
        item.connCharged = false
        queuedDataBytes -= item.length
        connSendWindow += item.length
        unstall(takeConnection = true) // DATA waiting for the connection window first, then the writers
        wakeBlocked()
    }

    /**
     * The windows of [item], a DATA frame of [s] not charged to both ([OutItem.Data.streamCharged]: a smaller
     * SETTINGS_INITIAL_WINDOW_SIZE gave its stream window back; [OutItem.Data.connCharged]: it waited and gave its
     * connection window back), taken again now that [nextData] found it writable: the whole frame when it fits, otherwise
     * a first part of what fits, without END_STREAM, with the rest back at the head of the stream's queue (section 6.9.1:
     * never more than either window).
     */
    private fun chargeAgain(
        s: H2Stream,
        item: OutItem.Data,
    ): ByteArray {
        var n = item.length.toLong()
        if (!item.streamCharged) n = minOf(n, s.sendWindow)
        if (!item.connCharged) n = minOf(n, connSendWindow)
        check(n > 0) { "DATA of stream ${s.id} without window" }
        val k = n.toInt()
        if (!item.streamCharged) s.sendWindow -= k
        if (item.connCharged) queuedDataBytes -= k else connSendWindow -= k
        dataWritten += k
        if (k == item.length) return item.frame
        val end = item.frame[4].toInt() and 0x1 != 0
        s.out.addFirst(
            OutItem
                .Data(FrameEncoder.data(s.id, item.frame, H2.FRAME_HEADER_SIZE + k, item.length - k, end), item.length - k)
                .also {
                    it.streamCharged = item.streamCharged
                    it.connCharged = item.connCharged
                },
        )
        return FrameEncoder.data(s.id, item.frame, H2.FRAME_HEADER_SIZE, k, false)
    }

    /**
     * SETTINGS_INITIAL_WINDOW_SIZE shrank (section 6.9.2): the DATA frames [sendData] queued but [poll] has not written
     * yet were charged against the larger stream window, while the peer counts them against the new one once it has our
     * acknowledgement, which goes out at once (section 6.5.3). Their stream window goes back, and they are charged again
     * when written ([chargeAgain]); the connection window is not touched ("A SETTINGS frame cannot alter the connection
     * flow-control window"). A frame partly written is not in a queue and goes first, under the old window.
     */
    internal fun unchargeQueuedData() {
        for (s in streams.values) {
            for (item in s.out) {
                if (item !is OutItem.Data || !item.streamCharged || item.length == 0) continue
                item.streamCharged = false
                s.sendWindow += item.length
            }
        }
    }

    /** Stream [s]'s queued DATA still charged to its window, which the peer has not seen yet: the peer's view adds it. */
    internal fun chargedQueued(s: H2Stream): Long {
        var n = 0L
        for (item in s.out) if (item is OutItem.Data && item.streamCharged) n += item.length
        return n
    }

    /** The peer's view of the connection window: what we hold plus the DATA charged to it but not written (section 6.9.1). */
    internal val peerViewOfConnectionWindow: Long get() = connSendWindow + queuedDataBytes

    /**
     * A window grew: [stalled] streams whose DATA can be written again go back to the DATA scheduler, most urgent first.
     * When the connection window grew ([takeConnection]), a frame both windows now cover whole takes its connection window
     * back at once, so a writer told of the window afterwards ([wakeBlocked], called after this) cannot take it from the frame
     * that waited for it. A stream window or a SETTINGS leaves the connection window to [poll].
     */
    internal fun unstall(takeConnection: Boolean = false) {
        if (stalled.isEmpty()) return
        val candidates = stalled.sortedWith(compareBy<H2Stream>({ it.urgency }, { it.id }))
        for (s in candidates) {
            val head = s.out.firstOrNull()
            if (head is OutItem.Data) {
                if (!writable(s, head)) continue
                if (takeConnection && !head.connCharged && head.length <= connSendWindow &&
                    (head.streamCharged || head.length <= s.sendWindow)
                ) {
                    head.connCharged = true
                    connSendWindow -= head.length
                    queuedDataBytes += head.length
                }
                dataReady.add(s)
            }
            stalled.remove(s)
        }
    }

    /** Credit [n] bytes of [s] back to the peer: the connection at once when due, the stream as one coalesced WINDOW_UPDATE. */
    internal fun credit(
        s: H2Stream,
        n: Long,
        now: Long,
    ) {
        creditConnection(n, now)
        if (s.state == StreamState.HALF_CLOSED_REMOTE || s.state == StreamState.CLOSED) return // no more data will come
        val inc = s.recv.onConsumed(n, now, rttNanos)
        if (inc <= 0) return
        s.pendingCredit += inc
        if (s.pendingCredit == inc.toLong()) creditReady.addLast(s)
    }

    internal fun creditConnection(
        n: Long,
        now: Long,
    ) {
        val inc = connRecv.onConsumed(n, now, rttNanos) + roomPastUnread()
        if (inc > 0) queueControl(FrameEncoder.windowUpdate(0, inc))
    }

    /** DATA arrived that the application has yet to read. */
    internal fun creditPastUnread() {
        val inc = roomPastUnread()
        if (inc > 0) queueControl(FrameEncoder.windowUpdate(0, inc))
    }

    /**
     * On a client, responses the application leaves unread must not hold the credit its other requests on the connection
     * need (section 5.2.2): the connection's window moves past them, up to `maxConnectionWindow` held in all. A server's
     * does not: the client decides how many requests are open there, and what they hold is the server's memory.
     */
    private fun roomPastUnread(): Int = if (client) connRecv.makeRoom() else 0

    /** Content of [s] that will never be read goes back to the connection window. */
    internal fun dropUnconsumed(s: H2Stream) {
        val n = s.unconsumed
        s.unconsumed = 0
        if (n > 0 && !closed) creditConnection(n, lastNow)
    }

    /**
     * How many times frames waiting in a stream's queue were dropped without being written (a reset, a connection error):
     * the driver wakes whoever waits for them to be written, which no write will now.
     */
    internal var queuedDropped = 0L

    /** Drops what [s] still had to send; DATA that was never written gives its window back to the connection. */
    internal fun dropQueued(s: H2Stream) {
        if (s.out.isNotEmpty()) queuedDropped++
        var refund = 0L
        for (item in s.out) if (item is OutItem.Data && item.connCharged) refund += item.length // a waiting one gave it back
        s.out.clear()
        dataReady.remove(s)
        s.refillBy = -1
        s.dataQueued = false
        stalled.remove(s)
        uncount(s)
        if (refund > 0) {
            queuedDataBytes -= refund
            connSendWindow += refund
            unstall(takeConnection = true) // DATA waiting for the connection window first, then the writers
        }
        wakeBlocked()
    }

    private fun want(
        s: H2Stream,
        n: Int,
    ) {
        s.wantsWindow = true
        s.wanted = n
        writers.add(s)
    }

    /**
     * Files where the writer of [s] waits, if it does: for its queued frame or its stream window (nothing to do until those
     * change), or for connection window, in the [DataScheduler].
     */
    internal fun file(s: H2Stream) {
        if (s.wantsWindow && !canSend(s)) forgetWriter(s)
        if (s.wantsWindow && !s.dataQueued && s.sendWindow > 0) {
            dataReady.await(s)
        } else {
            turnOver(s)
        }
    }

    /** [s] no longer waits for connection window; until now it waited for its turn ([sendMovedAt]). */
    private fun turnOver(s: H2Stream) {
        if (!s.awaitsConnection) return
        s.movedAt = maxOf(s.movedAt, dataMovedAt)
        dataReady.unawait(s)
    }

    /** Reports [H2Event.WindowAvailable] for [s] when it waits for window and its turn has come ([wakeBlocked]). */
    internal fun tryWake(s: H2Stream) {
        file(s)
        wakeBlocked()
    }

    /** The writer of [s] waits for nothing any more, and the connection window set aside for it is free. */
    internal fun forgetWriter(s: H2Stream) {
        s.wantsWindow = false
        writers.remove(s)
        dataReady.unawait(s)
        ungrant(s)
    }

    private fun ungrant(s: H2Stream) {
        if (s.grant == 0L) return
        granted -= s.grant
        s.grant = 0
        grants.remove(s)
    }

    /**
     * Tells the writers that wait for connection window of what is free of it ([H2Event.WindowAvailable]), in the order their
     * DATA goes (RFC 9218 section 10): the next one once no stream ahead of it has a frame queued or its writer on the way
     * with one, so that window the peer gives back in small amounts goes to the stream that would be sending. While more than
     * [TELL_AHEAD] is free a few others are told as well ([TOLD_AHEAD]), so that their frames are there when their turn comes.
     *
     * What a writer can use for one frame is set aside until it comes ([sendData]): one that just has something new does not
     * take it first. A writer that does not come within [REFILL_GRACE_NANOS] loses it to those that wait. So none waits while
     * window is free and nothing goes before it: whoever gives window back, files a writer or takes a stream out of the
     * [DataScheduler] calls this.
     */
    internal fun wakeBlocked() {
        if (closed || !dataReady.anyWaiting) return
        while (true) ungrant(grants.firstOrNull()?.takeIf { it.grantUntil <= lastNow } ?: break)
        while (connSendWindow > granted) {
            val ahead = connSendWindow - granted > TELL_AHEAD && dataReady.size < TOLD_AHEAD
            val s = dataReady.nextWaiting(ahead) ?: return
            file(s) // a smaller SETTINGS_INITIAL_WINDOW_SIZE may have taken its stream window meanwhile
            if (!s.awaitsConnection) continue
            s.grant = minOf(connSendWindow - granted, s.sendWindow, s.wanted.toLong(), H2.MIN_MAX_FRAME_SIZE.toLong())
            s.grantUntil = lastNow + REFILL_GRACE_NANOS
            granted += s.grant
            grants += s
            s.wantsWindow = false
            writers.remove(s)
            // the writer holds its next bytes: the less urgent streams wait a moment for them (see nextData)
            s.refillBy = s.grantUntil
            dataReady.add(s)
            turnOver(s)
            emit(H2Event.WindowAvailable(s.id))
        }
    }

    internal fun report(
        code: Http2ErrorCode,
        byPeer: Boolean,
        reason: String,
    ) {
        if (closedReported) return
        events.addLast(H2Event.Closed(code, byPeer, reason))
        closedReported = true
    }

    internal companion object {
        private const val MAX_PINGS_OUT = 16

        /**
         * A WINDOW_UPDATE increment below this many bytes is tiny (RFC 9113 section 10.5: "Providing tiny increments to flow
         * control in WINDOW_UPDATE frames"). Readers send them: one that credits each frame it read (Jetty's
         * SimpleFlowControlStrategy) credits exactly that frame, and Go's x/net/http2 (flow.go, inflow.add) credits what it
         * read, however little, once the window it granted is used up. Each follows DATA of ours, so each DATA frame we
         * write allows one ([TINY_CREDITS_HELD]); only increments beyond those are glitches.
         */
        const val TINY_CREDIT = 1_024

        /**
         * At most this many tiny increments are allowed ahead on one window (Envoy counts DATA frames sent against
         * WINDOW_UPDATEs received the same way): enough for a reader whose credits cross our DATA on the wire, no more.
         */
        const val TINY_CREDITS_HELD = 16

        /**
         * Priority signals per request that are no glitch: a client sends one or two for each (PRIORITY or PRIORITY_UPDATE), so counted
         * they would end a connection for its request rate alone. The request itself costs far more than they do.
         */
        const val FREE_PRIORITY_SIGNALS = 4
        const val FREE_PRIORITY_SIGNALS_HELD = 1_000

        /**
         * How long the other streams' DATA waits for a more urgent stream's writer that was just told to hand over its
         * next frame: the writer holds those bytes already, so it needs only a thread's turn.
         */
        const val REFILL_GRACE_NANOS = 2_000_000L

        /**
         * Connection window above which writers are told of it before their turn ([wakeBlocked]), as long as fewer than
         * [TOLD_AHEAD] streams have a frame queued or on the way: as many as the transport takes in one write. A peer that
         * gives back less than that at a time is one whose window limits the sending, and there it all goes in order.
         */
        const val TELL_AHEAD = 262_144L
        const val TOLD_AHEAD = 4
        private val EMPTY = ByteArray(0)
    }
}

/**
 * The deadline [nanos] after [from] (nanoseconds of the driver's clock), or [Long.MAX_VALUE], which no clock reaches, when
 * the sum does not fit: an infinite time in the settings (`Duration.INFINITE` is [Long.MAX_VALUE] nanoseconds) or one of
 * centuries is no deadline, never one that has passed.
 */
internal fun deadlineAfter(
    from: Long,
    nanos: Long,
): Long {
    val t = from + nanos
    return if (nanos > 0 && t < from) Long.MAX_VALUE else t
}

/**
 * The RFC 7540 weight (1 to 256) a request of RFC 9218 [urgency] carries next to its Priority field (RFC 9218 section
 * 2.1.1): Chromium's mapping of its eight priorities to HTTP/2 weights (`Spdy3PriorityToHttp2Weight`, 255.9 / 7 per
 * step: 256, 220, 183, 147, 110, 74, 37, 1), urgency 0 the heaviest. The incremental parameter has no RFC 7540
 * counterpart (every request depends on stream 0, so weights only share bandwidth among siblings) and is left out.
 */
internal fun rfc7540Weight(urgency: Int): Int = 2559 * (7 - urgency) / 70 + 1

/**
 * Client: a stream whose field section was never written is idle to the peer. It is dropped without a RST_STREAM (section
 * 6.4; a later stream closes it, section 5.1.1) and reported as not processed. Its field section was not HPACK-encoded yet
 * and its DATA gives its window back; the priority signals still queued for it go too: RFC 9218 section 7.1 wants them for
 * a stream that is open, half-closed (local) or idle, and this identifier is never used. Nothing of it is left.
 */
internal fun H2ConnectionCore.dropUnsent(
    s: H2Stream,
    code: Http2ErrorCode,
) {
    // no RST_STREAM goes, so nothing of the peer's can cross one: remembered as closed without a reset of ours, and a
    // frame of the peer's there is its error (section 6.6: only "an endpoint that has sent RST_STREAM" takes a
    // PUSH_PROMISE on a stream neither open nor half-closed (local); section 6.1: DATA is STREAM_CLOSED)
    closeStream(s, weReset = false)
    control.removeAll { isPrioritySignalOf(it, s.id) }
    emit(H2Event.StreamReset(s.id, code, byPeer = false, notProcessed = true))
}

/** Whether [frame], encoded, is a PRIORITY on stream [id] or a PRIORITY_UPDATE for it. */
private fun isPrioritySignalOf(
    frame: ByteArray,
    id: Int,
): Boolean {
    // the stream identifier is the frame header's, or the payload's first field
    val at =
        when (frame[3].toInt()) {
            FrameType.PRIORITY -> 5
            FrameType.PRIORITY_UPDATE -> 9
            else -> return false
        }
    var v = 0
    for (i in at until at + 4) v = (v shl 8) or (frame[i].toInt() and 0xff)
    return v == id
}
