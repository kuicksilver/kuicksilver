// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.webtransport

import io.ktor.utils.io.cancel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.readByteArray
import io.ktor.utils.io.readFully
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Fixtures
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.runtime.PROMPT
import io.kuicksilver.http3.runtime.RawPeer
import io.kuicksilver.http3.runtime.StoredSettings
import io.kuicksilver.http3.runtime.atMost
import io.kuicksilver.http3.runtime.awaitCondition
import io.kuicksilver.http3.runtime.awaitNoEndedDrainer
import io.kuicksilver.http3.runtime.forEachCancelledRun
import io.kuicksilver.http3.runtime.h3Test
import io.kuicksilver.http3.runtime.peerMayHaveClosed
import io.kuicksilver.http3.runtime.underCancellation
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConnection
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.selects.onTimeout
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** [wtOn] with WebTransport flow-control limits of our own. */
internal fun wtLimits(
    bidi: Long = 24,
    uni: Long = 24,
    data: Long = 3_932_160,
): Http3Settings =
    wtOn
        .toBuilder()
        .apply {
            webTransport { initialMaxStreamsBidi = bidi }
            webTransport { initialMaxStreamsUni = uni }
            webTransport { initialMaxData = data }
        }.build()

/** The settings of a raw WebTransport client that declares flow control (draft-16 section 5.1) with these limits. */
internal fun wtClientFlowSettings(
    bidi: Long = 10,
    uni: Long = 10,
    data: Long = 100_000,
): List<Pair<Long, Long>> =
    wtClientSettings +
        listOf(
            SettingsId.WT_INITIAL_MAX_STREAMS_BIDI to bidi,
            SettingsId.WT_INITIAL_MAX_STREAMS_UNI to uni,
            SettingsId.WT_INITIAL_MAX_DATA to data,
        )

/** A draft-14 client: it declares flow control by SETTINGS_WT_MAX_SESSIONS above 1 alone (its section 5.1). */
internal val draft14Client: List<Pair<Long, Long>> = listOf(SettingsId.H3_DATAGRAM to 1L, SettingsId.WT_MAX_SESSIONS_DRAFT14 to 4L)

/** A capsule on the wire (RFC 9297 section 3.2). */
internal fun capsuleBytes(
    type: Long,
    value: ByteArray,
): ByteArray = VarInt.encode(type) + VarInt.encode(value.size.toLong()) + value

/** The session's flow control, or null. */
internal val WebTransportSession.flow: WtSessionFlow? get() = (this as WtSessionImpl).flow

/** Waits until [cond], read on [h3]'s dispatcher, holds for [session]'s flow control. */
internal suspend fun Http3Connection.awaitFlow(
    session: WebTransportSession,
    cond: (WtSessionFlow) -> Boolean,
) {
    val f = assertNotNull(session.flow)
    withTimeout(5.seconds) {
        while (true) {
            val seen = f.changesForTest.value
            if (withContext(this@awaitFlow.session.dispatcher) { cond(f) }) return@withTimeout
            f.changesForTest.first { it != seen }
        }
    }
}

/** A raw client's session on [server]: its CONNECT stream once the 200 came, and the server's session. */
internal suspend fun CoroutineScope.rawSession(
    c: QuicConnection,
    server: Http3Connection,
    raw: RawPeer,
    token: String = WtTokens.H3,
): Pair<QuicStream, WebTransportSession> {
    val accepted = CompletableDeferred<WebTransportSession>()
    launch { accepted.complete(server.acceptRequest().acceptWebTransport()) }
    val st = c.openBidi()
    st.output.writeFully(raw.wtConnect(st, token))
    st.output.flush()
    assertEquals("200", readHeaders(st)[":status"])
    return st to withTimeout(atMost(5.seconds)) { accepted.await() }
}

/** The session closed for a flow-control violation and reset its CONNECT stream with WT_FLOW_CONTROL_ERROR. */
private suspend fun assertFlowControlClose(
    connect: QuicStream,
    session: WebTransportSession,
) {
    assertEquals(Http3ErrorCode.WT_FLOW_CONTROL_ERROR, resetCode(connect))
    assertIs<WebTransportException.FlowControl>(withTimeout(20.seconds) { session.closed.await() }.cause)
}

class WebTransportFlowControlTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Section 5.1: "If both endpoints take at least one of these actions, flow control is enabled". */
    @Test fun flowControlOnWhenBothSidesDeclareIt() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                assertNotNull(session.flow)
                assertNotNull(withTimeout(5.seconds) { serverSide.await() }.flow)
            }
        }

    @Test fun negative_noFlowControlWhenOneSideDoesNotDeclareIt() =
        h3Test {
            H3Pair.open(clientSettings = wtLimits(0, 0, 0), serverSettings = wtOn).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                assertNull(session.flow)
                assertNull(withTimeout(5.seconds) { serverSide.await() }.flow)
            }
        }

    /** Our flow-control settings go out only when non-zero, and declare the intent (section 5.5). */
    @Test fun settingsCarryTheInitialLimits() {
        val ours = WtSettings.ours(isServer = true, settings = wtLimits(7, 0, 9)).toMap()
        assertEquals(7L, ours[SettingsId.WT_INITIAL_MAX_STREAMS_BIDI])
        assertNull(ours[SettingsId.WT_INITIAL_MAX_STREAMS_UNI])
        assertEquals(9L, ours[SettingsId.WT_INITIAL_MAX_DATA])
        assertEquals(4L, ours[SettingsId.WT_MAX_SESSIONS_DRAFT14])
        // without flow control a draft-14 client is told one session, and nothing declares the intent
        val none = WtSettings.ours(isServer = true, settings = wtLimits(0, 0, 0)).toMap()
        assertEquals(1L, none[SettingsId.WT_MAX_SESSIONS_DRAFT14])
        assertFalse(WtFlow.declares(none, WtVersion.Draft16))
        assertFalse(WtFlow.declares(none, WtVersion.Draft14))
        // draft-14 section 5.1: "Sending SETTINGS_WT_MAX_SESSIONS with a value greater than "1"" declares it too
        assertTrue(WtFlow.declares(mapOf(SettingsId.WT_MAX_SESSIONS_DRAFT14 to 2L), WtVersion.Draft14))
        assertFalse(WtFlow.declares(mapOf(SettingsId.WT_MAX_SESSIONS_DRAFT14 to 2L), WtVersion.Draft16))
        // draft-02 has no flow control
        assertFalse(WtFlow.declares(ours, WtVersion.Draft02))
    }

    /**
     * Section 5.6.2: "An endpoint MUST NOT open more streams than permitted"; a blocked sender sends WT_STREAMS_BLOCKED
     * (5.6.3), and the receiver gives the slot back with WT_MAX_STREAMS as the stream closes (5.6).
     */
    @Test fun streamLimitHoldsAnOpenUntilWtMaxStreams() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(uni = 1)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val first = session.openUni()
                val second = async { session.openUni() }
                p.client.awaitFlow(session) { (it.sentForTest[WtFlow.STREAMS_BLOCKED_UNI] ?: 0) == 1 }
                assertFalse(second.isCompleted)
                first.output.writeFully("one".encodeToByteArray())
                first.output.flushAndClose()
                val s = withTimeout(5.seconds) { serverSide.await() }
                assertEquals(
                    "one",
                    s
                        .acceptUni()
                        .input
                        .readAllBytes()
                        .decodeToString(),
                )
                // the server's stream ended: WT_MAX_STREAMS 2, and the second open goes ahead
                withTimeout(5.seconds) { second.await() }
                assertEquals(2L, assertNotNull(session.flow).peerMaxStreamsForTest(bidi = false))
            }
        }

    /** Sections 5.4, 5.6.4, 5.6.5: writes wait for WT_MAX_DATA, a blocked sender says so, and every byte arrives. */
    @Test fun dataLimitHoldsWritesUntilWtMaxData() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(data = 1000)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val data = ByteArray(50_000) { it.toByte() }
                val st = session.openUni()
                launch {
                    st.output.writeFully(data)
                    st.output.flushAndClose()
                }
                // read from only now: a reader that keeps up returns the credit before the writer runs out of it
                p.client.awaitFlow(session) { (it.sentForTest[WtFlow.DATA_BLOCKED] ?: 0) >= 1 }
                assertEquals(1000L to 1000L, withContext(p.client.session.dispatcher) { assertNotNull(session.flow).sendDataForTest })
                val got = withTimeout(5.seconds) { serverSide.await() }.acceptUni().input.readAllBytes()
                assertContentEquals(data, got)
                p.client.awaitFlow(session) { it.sendDataForTest.first > 1000 }
            }
        }

    /**
     * Section 5.4: "For streams that were reset, implementing WT_MAX_DATA requires that the QUIC stack provide the
     * WebTransport implementation with information about the final size of streams": a reset stream the server never
     * accepted still counts its final size, so both sides agree on the credit it used.
     */
    @Test fun resetStreamCountsItsFinalSizeOnBothSides() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val st = session.openBidi()
                st.output.writeFully(ByteArray(4000))
                st.output.flush()
                // taken from the credit before the reset: what never went out is given back by the final size
                p.client.awaitFlow(session) { it.sendDataForTest.second == 4000L }
                st.reset(3) // the server never accepts it
                val second = session.openUni()
                second.output.writeFully(ByteArray(100))
                second.output.flushAndClose()
                assertEquals(
                    100,
                    s
                        .acceptUni()
                        .input
                        .readAllBytes()
                        .size,
                )
                awaitAgreement(p.client, session, p.server, s)
            }
        }

    /** A stream the server never accepts counts by the final size its FIN gives (section 5.4). */
    @Test fun unreadStreamCountsItsFinalSize() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val st = session.openBidi()
                st.output.writeFully(ByteArray(4000))
                st.output.flushAndClose()
                p.server.awaitFlow(s) { it.receiveDataForTest.second == 4000L }
                awaitAgreement(p.client, session, p.server, s)
            }
        }

    /** The same when the receiver stops reading: the reset that answers its STOP_SENDING carries the final size. */
    @Test fun stoppedStreamCountsItsFinalSizeOnBothSides() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val st = session.openUni()
                launch {
                    runCatching {
                        st.output.writeFully(ByteArray(200_000))
                        st.output.flushAndClose()
                    }
                }
                s.acceptUni().stopSending(4)
                val second = session.openUni()
                second.output.writeFully(ByteArray(100))
                second.output.flushAndClose()
                assertEquals(
                    100,
                    s
                        .acceptUni()
                        .input
                        .readAllBytes()
                        .size,
                )
                awaitAgreement(p.client, session, p.server, s)
            }
        }

    /**
     * Section 5.4, "both endpoints agree on how much WebTransport session flow control credit was consumed": after the
     * peer's STOP_SENDING fixed the final size, the application writing on takes no credit it never gives back.
     */
    @Test fun negative_writeAfterThePeersStopTakesNoCredit() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val st = session.openUni()
                st.output.writeFully(ByteArray(100))
                st.output.flush()
                val r = s.acceptUni()
                p.server.awaitFlow(s) { it.receiveDataForTest.second == 100L }
                r.stopSending(4)
                withTimeout(5.seconds) { (st as WtStreamImpl).st.sentFinalSize!!.await() }
                runCatching {
                    st.output.writeFully(ByteArray(5000))
                    st.output.flush()
                }
                val second = session.openUni()
                second.output.writeFully(ByteArray(10))
                second.output.flushAndClose()
                assertEquals(
                    10,
                    s
                        .acceptUni()
                        .input
                        .readAllBytes()
                        .size,
                )
                awaitAgreement(p.client, session, p.server, s)
                assertEquals(110L, withContext(p.client.session.dispatcher) { assertNotNull(session.flow).sendDataForTest.second })
            }
        }

    /** A writer waiting for credit when the peer stops the stream: the wait ends, the credit taken comes back. */
    @Test fun negative_stopWhileWaitingForCreditGivesItBack() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(data = 1000)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val st = session.openUni()
                val writing =
                    launch {
                        runCatching {
                            st.output.writeFully(ByteArray(5000))
                            st.output.flush()
                        }
                    }
                p.client.awaitFlow(session) { (it.sentForTest[WtFlow.DATA_BLOCKED] ?: 0) >= 1 }
                s.acceptUni().stopSending(4) // never read: the 1000 bytes are abandoned, so consumed
                writing.join()
                val second = session.openUni()
                second.output.writeFully(ByteArray(10))
                second.output.flushAndClose()
                assertEquals(10, withTimeout(5.seconds) { s.acceptUni().input.readAllBytes() }.size)
                awaitAgreement(p.client, session, p.server, s)
            }
        }

    /**
     * Section 5.6, "Endpoints SHOULD send WT_MAX_DATA and WT_MAX_STREAMS capsules as they consume data or close streams": a
     * stream stopped as it is accepted, before its reader ever ran, abandons its bytes all the same, and they come back
     * as credit. Accepted and stopped in one step on the session's dispatcher, so the reader is cancelled before it
     * starts (what a loaded host does by chance). Before, only a running reader gave them back: the session's whole
     * window stayed taken and the next stream's bytes never came.
     */
    @Test fun negative_aStreamStoppedBeforeItsReaderRanGivesItsCreditBack() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(data = 1000)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val st = session.openUni()
                st.output.writeFully(ByteArray(1000)) // the whole window
                st.output.flush()
                p.server.awaitFlow(s) { it.receiveDataForTest.second == 1000L }
                // the reader the accept launches runs on this dispatcher too: it is still queued when the stop cancels it
                withContext(p.server.session.dispatcher) { s.acceptUni().stopSending(4) }
                val second = session.openUni()
                second.output.writeFully(ByteArray(10))
                second.output.flushAndClose()
                assertEquals(10, withTimeout(5.seconds) { s.acceptUni().input.readAllBytes() }.size)
                awaitAgreement(p.client, session, p.server, s)
            }
        }

    /**
     * Section 5.3: both sides count the same streams. An open given up while it waits for the session's stream credit
     * takes no slot the peer never sees.
     */
    @Test fun negative_openCancelledWhileWaitingForTheSessionsCreditTakesNoSlot() = cancelledOpen(waitsForQuic = false)

    /** The same while it waits for the connection's (the QUIC peer's MAX_STREAMS), its session slot already taken. */
    @Test fun negative_openCancelledWhileWaitingForTheConnectionsCreditTakesNoSlot() = cancelledOpen(waitsForQuic = true)

    /**
     * A slot given back wakes the opens waiting for one. An open holding the session's last slot while it waits for the
     * connection's credit is given up: its slot goes back (section 5.3, nothing the peer saw), and the next open, which
     * waited for the session's credit, takes it at once. Before, the slot went back without waking anyone, so that open
     * slept on with a slot free until the peer happened to raise the limit (a cancelled open that won the race for new
     * credit stalled the next one for good).
     */
    @Test fun negative_aSlotGivenBackWakesTheNextOpen() =
        h3Test {
            // the server grants the client 4 unidirectional QUIC streams (its 3 HTTP/3 streams and one more) and 2
            // WebTransport ones: the first open takes the QUIC stream, the second a session slot and waits for QUIC credit
            val quic =
                io.kuicksilver.quic.quicConfig {
                    expert { resetStreamAt = true }
                    expert { maxUniStreams = 4 }
                }
            val server = wtLimits(uni = 2).toBuilder().apply { expert { grease = false } }.build()
            val client = wtOn.toBuilder().apply { expert { grease = false } }.build()
            H3Pair.open(clientSettings = client, serverSettings = server, serverQuic = quic).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val first = session.openUni()
                val holding = async { session.openUni() }
                p.client.awaitFlow(session) { it.openedForTest(false).first == 2L } // the last slot taken, waiting for QUIC
                val next = async { session.openUni() }
                p.client.awaitFlow(session) { (it.sentForTest[WtFlow.STREAMS_BLOCKED_UNI] ?: 0) >= 1 } // waiting for a slot
                holding.cancelAndJoin()
                // the slot went back and the waiting open took it, with its turn at the connection's credit (it waits there
                // now): the first open's turn, the given-up one's, and this one's
                val turns =
                    p.client.session.wtFairness
                        .opening(false)
                p.client.awaitFlow(session) { it.openedForTest(false).first == 2L && turns.grantsForTest == 3L }
                next.cancelAndJoin()
                p.client.awaitFlow(session) { it.openedForTest(false).first == 1L }
                first.output.writeFully("x".encodeToByteArray())
                first.output.flushAndClose()
                assertEquals(
                    "x",
                    s
                        .acceptUni()
                        .input
                        .readAllBytes()
                        .decodeToString(),
                )
                assertEquals(1L, withContext(p.server.session.dispatcher) { assertNotNull(s.flow).openedForTest(false).second })
            }
        }

    /**
     * Section 5.3: both sides count the same streams. An open whose caller was cancelled while its stream was opened, the
     * opening over before the caller came to wait for it (its thread was slow to get there), hands nobody the stream:
     * waiting on a finished opening returns it without looking at the caller's cancellation, so the open ends it as when
     * it was given up earlier, reset and stopped with code 0 keeping its header (section 4.4), and its slot comes back.
     */
    @Test fun negative_openCancelledBeforeItWaitsForItsFinishedOpeningEndsTheStream() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(bidi = 1)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val impl = session as WtSessionImpl
                var held = false
                val opener = launch(start = CoroutineStart.LAZY) { session.openBidi() }
                impl.openLaunchedForTest = { opening ->
                    impl.openLaunchedForTest = null
                    opener.cancel()
                    withContext(NonCancellable) { opening.join() }
                    // the wait below is the one on a finished opening: this caller got here cancelled
                    held = true
                }
                opener.start()
                withTimeout(5.seconds) { opener.join() }
                assertTrue(held, "the caller was held until its opening was over")
                assertTrue(opener.isCancelled, "the open was cancelled")
                val peer = withTimeout(5.seconds) { s.acceptBidi() }
                val reset = causeOf<WebTransportException.StreamReset> { withTimeout(5.seconds) { peer.input.readAllBytes() } }
                assertEquals(0L, reset.code)
                val stopped =
                    causeOf<WebTransportException.StreamStopped> {
                        withTimeout(5.seconds) {
                            while (true) {
                                peer.output.writeFully(ByteArray(1024))
                                peer.output.flush()
                            }
                        }
                    }
                assertEquals(0L, stopped.code)
                awaitCondition("the stream leaving the session's books") {
                    withContext(p.client.session.dispatcher) { impl.trackedForTest == 0 }
                }
                // its slot came back: the session's only one
                withTimeout(5.seconds) { session.openBidi() }.output.flushAndClose()
            }
        }

    private fun cancelledOpen(waitsForQuic: Boolean) =
        h3Test {
            // waiting for the QUIC credit: the server grants the client 4 unidirectional QUIC streams, its 3 HTTP/3 streams
            // and one more
            val quic =
                io.kuicksilver.quic.quicConfig {
                    expert { resetStreamAt = true }
                    if (waitsForQuic) expert { maxUniStreams = 4 }
                }
            val server = wtLimits(uni = if (waitsForQuic) 5 else 1).toBuilder().apply { expert { grease = false } }.build()
            val client = wtOn.toBuilder().apply { expert { grease = false } }.build()
            H3Pair.open(clientSettings = client, serverSettings = server, serverQuic = quic).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val first = session.openUni()
                val waiting = async { session.openUni() }
                if (waitsForQuic) {
                    // the session's slot taken: it waits for the QUIC credit now
                    p.client.awaitFlow(session) { it.openedForTest(false).first == 2L }
                } else {
                    p.client.awaitFlow(session) { (it.sentForTest[WtFlow.STREAMS_BLOCKED_UNI] ?: 0) >= 1 }
                }
                // given up while it still waits: joined, so its opening has stopped before any new credit can come. A
                // cancellation still pending when the first stream's slot came back let the opening take that slot and
                // open a stream after all (then reset, as nobody wanted it), and the open below waited for the slot of
                // a stream this test never accepts (a loaded host's test thread, preempted between the two)
                waiting.cancelAndJoin()
                p.client.awaitFlow(session) { it.openedForTest(false).first == 1L }
                if (waitsForQuic) {
                    // the QUIC credit of a retired stream may come late (the server batches MAX_STREAMS): the counts agree
                    first.output.writeFully("x".encodeToByteArray())
                    first.output.flushAndClose()
                    assertEquals(
                        "x",
                        s
                            .acceptUni()
                            .input
                            .readAllBytes()
                            .decodeToString(),
                    )
                    assertEquals(1L, withContext(p.server.session.dispatcher) { assertNotNull(s.flow).openedForTest(false).second })
                    return@useScoped
                }
                first.output.flushAndClose()
                assertEquals(
                    0,
                    s
                        .acceptUni()
                        .input
                        .readAllBytes()
                        .size,
                )
                val next = withTimeout(5.seconds) { session.openUni() }
                next.output.writeFully("x".encodeToByteArray())
                next.output.flushAndClose()
                assertEquals(
                    "x",
                    s
                        .acceptUni()
                        .input
                        .readAllBytes()
                        .decodeToString(),
                )
                val opened = withContext(p.client.session.dispatcher) { assertNotNull(session.flow).openedForTest(false).first }
                val peer = withContext(p.server.session.dispatcher) { assertNotNull(s.flow).openedForTest(false).second }
                assertEquals(2L, opened)
                assertEquals(opened, peer, "client and server count the same streams")
            }
        }

    /**
     * Exact reads (readFully, readByteArray(n)) never wait after their last bytes: what they read still gives credit
     * back, so a session of such streams never stalls (section 5.6). Here two reports give it: the input reports each chunk
     * the reader takes, and a stream's clean end counts what was handed to its input; the test fails only when neither
     * does. Each alone is pinned elsewhere: the reader's report by [negative_exactReadsOfAnOpenStreamGiveCreditBack] (no
     * end), the clean end by [negative_cleanlyEndedStreamsGiveCreditBackUnread] (no read).
     *
     * Every stream is read as it arrives, each by its own reader, so this pins the exact reads alone; the same streams read
     * one after another, which relies on our sender serving credit in open order, are [WtCreditOrderTest].
     */
    @Test fun negative_exactReadsOfEndedStreamsGiveCreditBack() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(data = 4000)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                launch {
                    repeat(12) {
                        val st = session.openUni()
                        st.output.writeFully(ByteArray(1000))
                        st.output.flushAndClose()
                    }
                }
                withTimeout(10.seconds) {
                    coroutineScope {
                        repeat(12) {
                            val r = s.acceptUni()
                            launch { if (it % 2 == 0) r.input.readFully(ByteArray(1000)) else r.input.readByteArray(1000) }
                        }
                    }
                }
            }
        }

    /**
     * A stream that ended cleanly with every byte handed to its input counts as consumed even before the application reads
     * it: what is left is at most what the application holds (one chunk here), and nothing more can come. Twelve streams
     * of 1000 bytes under a limit of 4000, accepted and never read: all of them get their credit. Before the clean end
     * counted, the session stalled at 4000.
     */
    @Test fun negative_cleanlyEndedStreamsGiveCreditBackUnread() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(data = 4000)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                launch {
                    repeat(12) {
                        val st = session.openUni()
                        st.output.writeFully(ByteArray(1000))
                        st.output.flushAndClose()
                    }
                }
                val held = ArrayList<Any>()
                withTimeout(10.seconds) { repeat(12) { held += s.acceptUni() } } // accepted, never read
                p.client.awaitFlow(session) { it.sendDataForTest.second == 12_000L }
                assertEquals(12, held.size)
            }
        }

    /** The same on one stream that never ends: each exact read reports the one before it when it looks for more. */
    @Test fun negative_exactReadsOfAnOpenStreamGiveCreditBack() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(data = 4000)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                val st = session.openUni()
                launch {
                    repeat(12) {
                        st.output.writeFully(ByteArray(1000) { i -> (it + i).toByte() })
                        st.output.flush()
                    }
                }
                val r = s.acceptUni()
                withTimeout(10.seconds) {
                    repeat(12) {
                        val b = ByteArray(1000)
                        r.input.readFully(b)
                        assertEquals(it.toByte(), b[0])
                    }
                }
            }
        }

    /**
     * Randomized through the real streams: writes, the writer's reset, the reader's stop, cancelled inputs and outputs, and
     * clean ends in random order on random streams, read in random styles (to the end, exact reads, readAvailable, part
     * then cancel); once everything ended both sides count the same bytes and streams, and neither keeps credit it will
     * never get back.
     */
    @Test fun randomizedStreamEndingsLeakNoCredit() =
        h3Test {
            for (seed in 0 until 8) {
                H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(data = 20_000)).useScoped { p ->
                    val rnd = kotlin.random.Random(seed)
                    val serverSide = CompletableDeferred<WebTransportSession>()
                    launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                    val session = p.client.webTransport(wtReq())
                    val s = withTimeout(5.seconds) { serverSide.await() }
                    repeat(16) {
                        val st = session.openUni()
                        val peer = withTimeout(5.seconds) { s.acceptUni() }
                        val style = rnd.nextInt(4)
                        val reader =
                            launch {
                                runCatching {
                                    when (style) {
                                        0 -> {
                                            peer.input.readAllBytes()
                                        }

                                        1 -> {
                                            while (true) peer.input.readFully(ByteArray(500))
                                        }

                                        2 -> {
                                            val b = ByteArray(700)
                                            while (true) if (peer.input.readAvailable(b, 0, b.size) < 0) break
                                        }

                                        else -> {
                                            peer.input.readByteArray(300)
                                            peer.input.cancel(null)
                                        }
                                    }
                                }
                            }
                        val writer =
                            launch {
                                runCatching {
                                    repeat(rnd.nextInt(1, 6)) { st.output.writeFully(ByteArray(rnd.nextInt(1, 9000))) }
                                    st.output.flush()
                                }
                            }
                        when (rnd.nextInt(5)) {
                            0 -> {
                                st.reset(1)
                            }

                            1 -> {
                                peer.stopSending(2)
                            }

                            2 -> {
                                peer.input.cancel(null)
                            }

                            3 -> {
                                st.output.cancel(null)
                            }

                            else -> {}
                        }
                        writer.join()
                        runCatching { st.output.flushAndClose() }
                        reader.join()
                    }
                    awaitAgreement(p.client, session, p.server, s)
                    val opened = withContext(p.client.session.dispatcher) { assertNotNull(session.flow).openedForTest(false).first }
                    val peerOpened = withContext(p.server.session.dispatcher) { assertNotNull(s.flow).openedForTest(false).second }
                    assertEquals(opened, peerOpened, "seed $seed")
                    // a last stream still finds room: nothing stayed taken
                    val last = session.openUni()
                    last.output.writeFully(ByteArray(10_000))
                    last.output.flushAndClose()
                    assertEquals(10_000, withTimeout(5.seconds) { s.acceptUni().input.readAllBytes() }.size, "seed $seed")
                }
            }
        }

    /** A raw client that declares flow control, its session on a server with [serverSettings], then [block]. */
    private fun rawFlowTest(
        serverSettings: Http3Settings = wtOn,
        clientSettings: List<Pair<Long, Long>> = wtClientFlowSettings(),
        connectToken: String = WtTokens.H3,
        block: suspend CoroutineScope.(c: QuicConnection, raw: RawPeer, connect: QuicStream, session: WebTransportSession) -> Unit,
    ) = h3Test { rawFlow(serverSettings, clientSettings, connectToken, block) }

    /** [rawFlowTest] in virtual time. */
    private fun virtualFlowTest(
        clientSettings: List<Pair<Long, Long>> = wtClientFlowSettings(),
        block: suspend CoroutineScope.(c: QuicConnection, raw: RawPeer, connect: QuicStream, session: WebTransportSession) -> Unit,
    ) = virtualTest { rawFlow(wtOn, clientSettings, WtTokens.H3, block) }

    private suspend fun rawFlow(
        serverSettings: Http3Settings,
        clientSettings: List<Pair<Long, Long>>,
        connectToken: String,
        block: suspend CoroutineScope.(c: QuicConnection, raw: RawPeer, connect: QuicStream, session: WebTransportSession) -> Unit,
    ) {
        QuicPair.open(H3Fixtures.quic).useScoped { q ->
            val (c, s) = q.connect(H3Fixtures.quic)
            val server = Http3Connection.server(s, serverSettings)
            val raw = RawPeer(c)
            raw.openControl(clientSettings)
            val (connect, session) = rawSession(c, server, raw, connectToken)
            block(c, raw, connect, session)
            assertFalse(server.closed.isCompleted) // a session error, not a connection error
        }
    }

    /** A capsule on the CONNECT stream, in a DATA frame as HTTP/3 carries the Capsule Protocol (RFC 9297 section 3.1). */
    private suspend fun QuicStream.capsule(
        type: Long,
        value: ByteArray,
    ) = peerMayHaveClosed {
        output.writeFully(RawPeer.dataFrame(capsuleBytes(type, value)))
        output.flush()
    }

    /**
     * The capsules a session has to send stay bounded while its CONNECT stream takes none: one per type, the latest value,
     * however often the peer's limits move. The session is blocked at 200 limits one after another, for data and for
     * streams, while the first capsule's write waits; then only the latest report of each kind goes, not one per limit
     * (sections 5.6.3 and 5.6.5: "A sender is not required to send" them; a later one says all an earlier one did).
     */
    @Test fun negative_capsulesWaitingForTheConnectStreamStayOnePerType() =
        rawFlowTest(clientSettings = wtClientFlowSettings(bidi = 1, uni = 1, data = 1)) { _, _, connect, session ->
            val s = session as WtSessionImpl
            val release = CompletableDeferred<Unit>()
            val written = ArrayList<Pair<Long, Long>>() // on the session's dispatcher
            withContext(s.dispatcherForTest) {
                s.beforeFlowCapsuleForTest = {
                    written += it.type to assertNotNull(WtFlow.valueOf(it))
                    release.await()
                }
            }
            val out = session.openUni()
            out.output.writeFully(ByteArray(10_000))
            out.output.flush()
            val opens = ArrayList<kotlinx.coroutines.Job>()
            val f = assertNotNull(session.flow)

            suspend fun blocked(times: Int) =
                awaitCondition("the session blocked at limit $times") {
                    withContext(s.dispatcherForTest) {
                        f.sentForTest[WtFlow.DATA_BLOCKED] == times && f.sentForTest[WtFlow.STREAMS_BLOCKED_UNI] == times
                    }
                }
            opens += launch { runCatching { session.openUni() } }
            blocked(1)
            for (limit in 2L..200L) {
                connect.capsule(WtFlow.MAX_DATA, VarInt.encode(limit))
                connect.capsule(WtFlow.MAX_STREAMS_UNI, VarInt.encode(limit))
                // the open that waited took the new slot, so the next one reports the new limit
                awaitCondition("the waiting open served") {
                    withContext(s.dispatcherForTest) { f.openedForTest(false).first == limit }
                }
                opens += launch { runCatching { session.openUni() } }
                blocked(limit.toInt())
            }
            withContext(s.dispatcherForTest) { assertEquals(1, written.size, "the first capsule holds the writer") }
            release.complete(Unit)
            awaitCondition("the latest reports going out") {
                withContext(s.dispatcherForTest) {
                    (WtFlow.DATA_BLOCKED to 200L) in written && (WtFlow.STREAMS_BLOCKED_UNI to 200L) in written
                }
            }
            withContext(s.dispatcherForTest) { assertTrue(written.size <= 3, "one more of each type at most: $written") }
            opens.forEach { it.cancel() }
            assertFalse(session.closed.isCompleted)
        }

    /** Section 5.6.2: "If an endpoint receives an incoming stream for a session that would exceed the advertised Maximum Streams value". */
    @Test fun negative_streamBeyondTheLimitClosesTheSession() =
        rawFlowTest(serverSettings = wtLimits(uni = 1)) { _, raw, connect, session ->
            raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id), fin = true)
            raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id), fin = true)
            assertFlowControlClose(connect, session)
        }

    @Test fun negative_bidiStreamBeyondTheLimitClosesTheSession() =
        rawFlowTest(serverSettings = wtLimits(bidi = 1)) { c, _, connect, session ->
            c.wtBidi(connect.id)
            c.wtBidi(connect.id)
            assertFlowControlClose(connect, session)
        }

    /** Section 5.6.4: "If an endpoint receives Stream Body data in excess of this limit". */
    @Test fun negative_dataBeyondTheLimitClosesTheSession() =
        rawFlowTest(serverSettings = wtLimits(data = 100)) { _, raw, connect, session ->
            raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + ByteArray(1000), fin = true)
            assertFlowControlClose(connect, session)
        }

    /**
     * A session closed for a flow-control error cancels its capsule reader (End.FlowControl) while the connection lives: that
     * reader, and every other one of the session, leaves the server's drainers (H3Session.drains), so the connection keeps
     * none of the closed session's readers.
     */
    @Test fun negative_aFlowControlCloseLeavesNoReaderOfTheSessionInTheDrainers() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtLimits(data = 100))
                val raw = RawPeer(c)
                raw.openControl(wtClientFlowSettings())
                val (connect, session) = rawSession(c, server, raw)
                raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + ByteArray(1000), fin = true)
                assertFlowControlClose(connect, session)
                // the CONNECT stream's own reader may still wait for the client's FIN: only ended readers count here
                awaitNoEndedDrainer(server.session, requestStreams = false)
                assertFalse(server.closed.isCompleted) // a session error, not a connection error
            }
        }

    /**
     * Section 5.6.4 on bytes nobody has read: a stream without FIN that the application never accepts still counts what
     * the transport received (its highest offset), so the session closes when that passes the limit.
     */
    @Test fun negative_unreadBytesWithoutFinBeyondTheLimitCloseTheSession() =
        rawFlowTest(serverSettings = wtLimits(data = 100)) { _, raw, connect, session ->
            raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + ByteArray(150), fin = false)
            assertFlowControlClose(connect, session)
        }

    /**
     * Streams the router rejects before their session exists (beyond its buffering bound) still count against the
     * session's flow control once it does (section 5.6.2: the limit "includes streams that have been closed"), their
     * bytes too (section 5.4).
     */
    @Test fun streamsRejectedBeforeTheSessionCount() =
        rejectedBeforeTheSession(uniLimit = 24) { _, session, server ->
            server.awaitFlow(session) { it.openedForTest(false).second == 18L && it.receiveDataForTest.second == 180L }
            assertFalse(session.closed.isCompleted)
        }

    @Test fun negative_streamsRejectedBeforeTheSessionBeyondItsLimitCloseIt() =
        rejectedBeforeTheSession(uniLimit = 17) { connect, session, _ -> assertFlowControlClose(connect, session) }

    /** A raw client sends 18 streams of 10 bytes for its session before the server accepts it: 16 wait, 2 are rejected. */
    private fun rejectedBeforeTheSession(
        uniLimit: Long,
        check: suspend (QuicStream, WebTransportSession, Http3Connection) -> Unit,
    ) = h3Test {
        QuicPair.open(H3Fixtures.quic).useScoped { q ->
            val (c, s) = q.connect(H3Fixtures.quic)
            val server = Http3Connection.server(s, wtLimits(uni = uniLimit))
            val raw = RawPeer(c)
            raw.openControl(wtClientFlowSettings())
            val connect = c.openBidi()
            connect.output.writeFully(raw.wtConnect(connect))
            connect.output.flush()
            val request = server.acceptRequest()
            repeat(18) { raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + ByteArray(10), fin = true) }
            withTimeout(5.seconds) {
                server.session.wt.bufferedCount
                    .first { it == WtStreamRouter.MAX_BUFFERED_STREAMS }
            }
            val session = request.acceptWebTransport()
            // a session the tallies close at once may reset its CONNECT stream before the client read the 200: the reset
            // then drops it, and the check below tells why
            val status =
                try {
                    readHeaders(connect)[":status"]
                } catch (e: io.kuicksilver.quic.QuicException.StreamError.Reset) {
                    assertEquals(Http3ErrorCode.WT_FLOW_CONTROL_ERROR, e.code)
                    null
                }
            if (status != null) assertEquals("200", status)
            check(connect, session, server)
        }
    }

    /**
     * draft-14 closes the session only on a WT_MAX_DATA or WT_MAX_STREAMS "less than a previously received value"
     * (its sections 5.6.2, 5.6.4): an equal one changes nothing, a lower one closes it.
     */
    @Test fun draft14AcceptsAnEqualLimitAndRefusesALowerOne() =
        rawFlowTest(clientSettings = draft14Client, connectToken = WtTokens.LEGACY) { _, _, connect, session ->
            assertEquals(WtVersion.Draft14, (session as WtSessionImpl).version)
            connect.capsule(WtFlow.MAX_DATA, VarInt.encode(1000))
            connect.capsule(WtFlow.MAX_DATA, VarInt.encode(1000))
            connect.capsule(WtFlow.MAX_STREAMS_UNI, VarInt.encode(3))
            connect.capsule(WtFlow.MAX_STREAMS_UNI, VarInt.encode(3))
            session.openUni().output.flushAndClose() // the raised limit is taken: nothing closed it
            assertFalse(session.closed.isCompleted)
            connect.capsule(WtFlow.MAX_DATA, VarInt.encode(999))
            assertFlowControlClose(connect, session)
        }

    /**
     * The draft-14 interop risk made visible: a client that declared flow control only by SETTINGS_WT_MAX_SESSIONS (its
     * initial limits 0) and never raises them leaves our open waiting at zero credit; after STALL_AFTER the session's
     * creditStall says so, for the engines' logs. A draft-16 peer with zero limits is not reported this way.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun draft14PeerWithoutCreditIsReported() =
        h3Test {
            for (draft14 in listOf(true, false)) {
                QuicPair.open(H3Fixtures.quic).useScoped { q ->
                    val (c, s) = q.connect(H3Fixtures.quic)
                    val server = Http3Connection.server(s, wtOn)
                    val raw = RawPeer(c)
                    raw.openControl(if (draft14) draft14Client else wtClientFlowSettings(0, 0, 1))
                    val (_, session) = rawSession(c, server, raw, if (draft14) WtTokens.LEGACY else WtTokens.H3)
                    server.session.wtTimer = {} // the stall's ten seconds pass at once
                    val opening = launch { runCatching { session.openUni() } }
                    val stall = (session as io.kuicksilver.http3.WebTransportDiagnostics).creditStall
                    if (draft14) {
                        assertTrue("SETTINGS_WT_MAX_SESSIONS" in withTimeout(5.seconds) { stall.await() })
                    } else {
                        // blocked at zero too (no uni credit), but a draft-16 peer declared its limits: nothing to report
                        server.awaitFlow(session) { (it.sentForTest[WtFlow.STREAMS_BLOCKED_UNI] ?: 0) == 1 }
                        assertFalse(stall.isCompleted)
                    }
                    opening.cancel()
                }
            }
        }

    /** A completion handler of the application on creditStall that throws is reported by the endpoint; the session goes on. */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun negative_aThrowingHandlerOfTheStallEndsNothing() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(draft14Client)
                val (_, session) = rawSession(c, server, raw, WtTokens.LEGACY)
                server.session.wtTimer = {}
                val stall = (session as io.kuicksilver.http3.WebTransportDiagnostics).creditStall
                stall.invokeOnCompletion { error("the application's handler") }
                val opening = launch { runCatching { session.openUni() } }
                withTimeout(5.seconds) { stall.await() }
                awaitCondition("the handler's failure is counted") { q.server.stats.uncaughtFailures == 1L }
                assertFalse(session.closed.isCompleted || server.closed.isCompleted)
                opening.cancel()
            }
        }

    /**
     * Credit for exact reads on streams that stay open and idle: two streams of 1000 bytes without FIN are read exactly
     * and left alone; a third that needs 3000 more of a 4000-byte window still gets them.
     */
    @Test fun negative_exactReadsOfIdleOpenStreamsGiveCreditBack() = idleReaders { input -> input.readFully(ByteArray(1000)) }

    /** The same for a reader that waits for a large amount at once and then leaves the stream alone. */
    @Test fun negative_awaitContentOfIdleOpenStreamsGivesCreditBack() = idleReaders { input -> input.awaitContent(1000) }

    private fun idleReaders(read: suspend (io.ktor.utils.io.ByteReadChannel) -> Unit) =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtLimits(data = 4000)).useScoped { p ->
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                val session = p.client.webTransport(wtReq())
                val s = withTimeout(5.seconds) { serverSide.await() }
                repeat(2) {
                    val st = session.openUni()
                    st.output.writeFully(ByteArray(1000))
                    st.output.flush() // no FIN: the stream stays open
                    read(withTimeout(5.seconds) { s.acceptUni() }.input)
                }
                val third = session.openUni()
                launch {
                    third.output.writeFully(ByteArray(3000))
                    third.output.flushAndClose()
                }
                assertEquals(3000, withTimeout(10.seconds) { s.acceptUni().input.readAllBytes() }.size)
            }
        }

    /**
     * Section 8: the connection's receive window is kept at what its open sessions may have in flight together, so a
     * session nobody reads cannot hold all of the connection's credit; without a session it stays QUIC's own.
     */
    @OptIn(io.kuicksilver.annotations.InternalKuicksilverApi::class)
    @Test
    fun connectionWindowFollowsTheOpenSessions() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val limits = io.kuicksilver.quic.runtime.QuicStreamLimits
                assertEquals(io.kuicksilver.quic.QuicConfig.Default.initialConnectionWindow, limits.receiveLimit(p.server.quic))
                val serverSide = CompletableDeferred<WebTransportSession>()
                launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
                p.client.webTransport(wtReq())
                withTimeout(5.seconds) { serverSide.await() }
                withTimeout(5.seconds) {
                    while (limits.receiveLimit(p.server.quic)!! < wtOn.webTransportInitialMaxData) kotlinx.coroutines.yield()
                }
                withTimeout(5.seconds) {
                    while (limits.receiveLimit(p.client.quic)!! < wtOn.webTransportInitialMaxData) kotlinx.coroutines.yield()
                }
            }
        }

    /**
     * A read cancelled while it waits (a timeout around it, a select that picks another branch) loses nothing: 400 KB of
     * numbered bytes arrive whole and in order whatever the reader gives up on the way.
     *
     * A read that returned is kept from inside the cancelled block ([done]), not from the block's result: the timeout is
     * asynchronous to the block (it fires on another thread), and when it fires after `readAvailable` returned but before
     * the block completed, `withTimeoutOrNull` returns null and drops the count of bytes the read already copied out.
     * That loss is the caller's, whatever the channel; a test that took the null as "nothing read" saw 1500 bytes (one
     * buffer) missing on a loaded host ("byte 155648 ==> expected: <28> but was: <22>": 22 is the byte at 155648 + 1500).
     */
    @Test fun negative_cancelledReadsLoseNoBytes() {
        virtualTest {
            assertCancelledReadsLoseNothing("a timeout") { read -> withTimeoutOrNull(Duration.parse("50us")) { read() } }
            assertCancelledReadsLoseNothing("a select") { read ->
                // the read is cancelled and retried when the timeout wins
                val reading = async { read() }
                kotlinx.coroutines.selects.select<Unit> {
                    reading.onAwait {}
                    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
                    onTimeout(1) {}
                }
                reading.cancel()
                reading.join()
            }
        }
        // the cancellation meets the read as it resumes too, with the chunk it waited for
        forEachCancelledRun { d -> assertCancelledReadsLoseNothing("$d") { read -> underCancellation(d) { read() } } }
    }

    /** [readOnce] runs the read it is given and may cancel it; the bytes of a real stream arrive whole all the same. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private suspend fun assertCancelledReadsLoseNothing(
        how: String,
        readOnce: suspend CoroutineScope.(read: suspend () -> Unit) -> Unit,
    ) = H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
        val serverSide = CompletableDeferred<WebTransportSession>()
        launch { serverSide.complete(p.server.acceptRequest().acceptWebTransport()) }
        val session = p.client.webTransport(wtReq())
        val s = withTimeout(PROMPT) { serverSide.await() }
        p.quic.net.delay = 5.milliseconds // so the reader is often ahead of the data, and waits
        val total = 400_000
        val st = session.openUni()
        launch {
            st.output.writeFully(ByteArray(total) { (it % 251).toByte() })
            st.output.flushAndClose()
        }
        val r = s.acceptUni().input
        val b = ByteArray(1500)
        var got = 0
        var gaveUp = 0
        withTimeout(60.seconds) {
            while (true) {
                // set as the read returns, inside the block that is cancelled
                val done = kotlin.concurrent.atomics.AtomicInt(-2)
                readOnce { done.store(r.readAvailable(b, 0, b.size)) }
                val n = done.load().takeIf { it != -2 }
                if (n == null) {
                    gaveUp++
                    continue
                }
                if (n < 0) break
                for (i in 0 until n) assertEquals(((got + i) % 251).toByte(), b[i], "$how: byte ${got + i}")
                got += n
            }
        }
        assertEquals(total, got, how)
        assertTrue(gaveUp > 0, "$how: no read was cancelled")
    }

    /**
     * A session that ends before it starts (its exchange over during the accept) never counted among the connection's
     * flow-controlled sessions, so its end does not count it down: the count and the receive-window floor stay right.
     */
    @Test fun negative_sessionEndedBeforeItStartedLeavesTheCountAlone() =
        h3Test {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val (c, s) = q.connect(H3Fixtures.quic)
                val server = Http3Connection.server(s, wtOn)
                val raw = RawPeer(c)
                raw.openControl(wtClientFlowSettings())
                server.session.endBeforeStartForTest = true
                val (_, ended) = rawSession(c, server, raw)
                withTimeout(5.seconds) { ended.closed.await() }
                assertEquals(0 to 0L, withContext(server.session.dispatcher) { server.session.wtFlowSessionsForTest })
                server.session.endBeforeStartForTest = false
                rawSession(c, server, raw)
                assertEquals(
                    1 to wtOn.webTransportInitialMaxData,
                    withContext(server.session.dispatcher) { server.session.wtFlowSessionsForTest },
                )
            }
        }

    /** With flow control on both sides a client opens several sessions on one connection, each with its own streams. */
    @Test fun clientOpensSeveralSessionsOnOneConnection() =
        h3Test {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val accepted = kotlinx.coroutines.channels.Channel<WebTransportSession>(4)
                launch { repeat(3) { accepted.send(p.server.acceptRequest().acceptWebTransport()) } }
                val sessions = List(3) { p.client.webTransport(wtReq()) }
                val server = List(3) { withTimeout(5.seconds) { accepted.receive() } }.associateBy { it.sessionId }
                for (c in sessions) {
                    val st = c.openUni()
                    st.output.writeFully("to ${c.sessionId}".encodeToByteArray())
                    st.output.flushAndClose()
                    assertEquals(
                        "to ${c.sessionId}",
                        assertNotNull(server[c.sessionId])
                            .acceptUni()
                            .input
                            .readAllBytes()
                            .decodeToString(),
                    )
                }
            }
        }

    /** The client's own webTransportMaxSessions caps the sessions it puts on one connection. */
    @Test fun negative_clientBeyondItsOwnLimitIsRefused() =
        h3Test {
            val client = wtOn.toBuilder().apply { webTransport { maxSessions = 2 } }.build()
            H3Pair.open(clientSettings = client, serverSettings = wtOn).useScoped { p ->
                launch { repeat(2) { p.server.acceptRequest().acceptWebTransport() } }
                repeat(2) { p.client.webTransport(wtReq()) }
                assertFailsWith<WebTransportException.ConnectionFull> { p.client.webTransport(wtReq()) }
            }
        }

    /** Section 5.2: a server at its limit refuses with H3_REQUEST_REJECTED, which reaches the client as not processed. */
    @Test fun negative_serverAtItsLimitRefusesUnprocessed() =
        h3Test {
            val server = wtOn.toBuilder().apply { webTransport { maxSessions = 1 } }.build()
            H3Pair.open(clientSettings = wtOn, serverSettings = server).useScoped { p ->
                launch { p.server.acceptRequest().acceptWebTransport() }
                p.client.webTransport(wtReq())
                val e = assertFailsWith<io.kuicksilver.http3.Http3Exception.RequestNotProcessed> { p.client.webTransport(wtReq()) }
                assertTrue(e.retrySafe)
            }
        }

    /** One byte beyond the limit is too many (the limit itself passes, below). */
    @Test fun negative_dataOneByteBeyondTheLimitClosesTheSession() =
        rawFlowTest(serverSettings = wtLimits(data = 100)) { _, raw, connect, session ->
            raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + ByteArray(101), fin = true)
            assertFlowControlClose(connect, session)
        }

    /** The data limit holds across streams: two streams of 60 bytes pass a limit of 100 only together with credit. */
    @Test fun negative_dataSpreadOverStreamsBeyondTheLimitClosesTheSession() =
        rawFlowTest(serverSettings = wtLimits(data = 100)) { _, raw, connect, session ->
            // neither stream is read, so no credit comes back between them
            raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + ByteArray(60), fin = true)
            raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + ByteArray(60), fin = true)
            assertFlowControlClose(connect, session)
        }

    /** A reset stream counts its final size against the limit, unread bytes included (section 5.4). */
    @Test fun negative_resetStreamBeyondTheLimitClosesTheSession() =
        rawFlowTest(serverSettings = wtLimits(data = 100)) { _, raw, connect, session ->
            val header = VarInt.encode(StreamType.WT_UNI) + VarInt.encode(connect.id)
            val st = raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + ByteArray(150))
            // section 4.4: the header goes reliably, so the stream reaches its session whatever the reset discards
            @OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)
            st.resetAt(Http3ErrorCode.NO_ERROR, header.size.toLong())
            assertFlowControlClose(connect, session)
        }

    /** WT_MAX_STREAMS of exactly 2^60 is allowed (section 5.6.2: "This value cannot exceed 2^60"). */
    @Test fun wtMaxStreamsOf2To60IsAllowed() =
        virtualFlowTest { _, raw, connect, session ->
            connect.capsule(WtFlow.MAX_STREAMS_BIDI, VarInt.encode(1L shl 60))
            connect.capsule(WtFlow.STREAMS_BLOCKED_UNI, VarInt.encode(1L shl 60))
            raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + "ok".encodeToByteArray(), fin = true)
            assertEquals(
                "ok",
                session
                    .acceptUni()
                    .input
                    .readAllBytes()
                    .decodeToString(),
            )
            connect.capsule(WT_DRAIN_SESSION, ByteArray(0)) // the capsules came on another stream: one after them says that they were read
            withTimeout(PROMPT) { session.drainRequested.first { it } }
            assertEquals(
                1L shl 60,
                withContext((session as WtSessionImpl).dispatcherForTest) {
                    assertNotNull(session.flow).peerMaxStreamsForTest(true)
                },
            )
        }

    /** A WT_MAX_DATA that lowers the limit is as wrong as one that keeps it. */
    @Test fun negative_wtMaxDataThatLowersClosesTheSession() =
        rawFlowTest { _, _, connect, session ->
            connect.capsule(WtFlow.MAX_DATA, VarInt.encode(200_000))
            connect.capsule(WtFlow.MAX_DATA, VarInt.encode(150_000))
            assertFlowControlClose(connect, session)
        }

    /** The limit counts the body only: a header of any length (here a non-minimal Session ID) is free (section 5.4). */
    @Test fun dataUpToTheLimitPassesWhateverTheHeader() =
        rawFlowTest(serverSettings = wtLimits(data = 100)) { _, raw, connect, session ->
            val longId = byteArrayOf(0xc0.toByte(), 0, 0, 0, 0, 0, 0, connect.id.toByte())
            raw.uni(StreamType.WT_UNI, longId + ByteArray(100), fin = true)
            assertEquals(
                100,
                session
                    .acceptUni()
                    .input
                    .readAllBytes()
                    .size,
            )
            assertFalse(session.closed.isCompleted)
        }

    /** Section 5.6.4: "a WT_MAX_DATA capsule with a Maximum Data value that does not increase the Maximum Data value previously received". */
    @Test fun negative_wtMaxDataThatDoesNotIncreaseClosesTheSession() =
        rawFlowTest { _, _, connect, session ->
            connect.capsule(WtFlow.MAX_DATA, VarInt.encode(100_000)) // the client's SETTINGS_WT_INITIAL_MAX_DATA
            assertFlowControlClose(connect, session)
        }

    /** Section 5.6.2: "If an endpoint receives a WT_MAX_STREAMS capsule that does not increase the Maximum Streams value". */
    @Test fun negative_wtMaxStreamsThatDoesNotIncreaseClosesTheSession() =
        rawFlowTest { _, _, connect, session ->
            connect.capsule(WtFlow.MAX_STREAMS_UNI, VarInt.encode(5))
            assertFlowControlClose(connect, session)
        }

    /**
     * draft-17 sections 5.6.2 and 5.6.4 spell out what "previously received" is before any capsule: WT_MAX_STREAMS that
     * does not increase "the corresponding initial value (SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI or
     * SETTINGS_WT_INITIAL_MAX_STREAMS_UNI) if no WT_MAX_STREAMS capsule of that type has been received", and WT_MAX_DATA
     * that does not increase "the value of SETTINGS_WT_INITIAL_MAX_DATA if no WT_MAX_DATA capsule has been received", close
     * a draft-17 session with WT_FLOW_CONTROL_ERROR.
     */
    @Test fun negative_draft17FirstLimitCapsuleMustExceedTheInitialSetting() {
        for ((type, value) in listOf(WtFlow.MAX_DATA to 100_000L, WtFlow.MAX_STREAMS_BIDI to 10L, WtFlow.MAX_STREAMS_UNI to 10L)) {
            rawFlowTest(clientSettings = wtClientFlowSettings() + (SettingsId.WT_ENABLED_DRAFT17 to 1L)) { _, _, connect, session ->
                assertEquals(WtVersion.Draft17, (session as WtSessionImpl).version)
                connect.capsule(type, VarInt.encode(value))
                assertFlowControlClose(connect, session)
            }
        }
    }

    /** Section 5.6.2: "Recipients of a capsule with a Maximum Streams value larger than this limit". */
    @Test fun negative_wtMaxStreamsBeyond2To60ClosesTheSession() =
        rawFlowTest { _, _, connect, session ->
            connect.capsule(WtFlow.MAX_STREAMS_BIDI, VarInt.encode((1L shl 60) + 1))
            assertFlowControlClose(connect, session)
        }

    /** Section 5.6.3: the same bound for WT_STREAMS_BLOCKED. */
    @Test fun negative_wtStreamsBlockedBeyond2To60ClosesTheSession() =
        rawFlowTest { _, _, connect, session ->
            connect.capsule(WtFlow.STREAMS_BLOCKED_UNI, VarInt.encode((1L shl 60) + 1))
            assertFlowControlClose(connect, session)
        }

    /** A raised limit is taken: the server opens streams up to the client's new WT_MAX_STREAMS. */
    @Test fun wtMaxStreamsRaisesTheLimit() =
        rawFlowTest(clientSettings = wtClientFlowSettings(uni = 1)) { _, _, connect, session ->
            session.openUni().output.flushAndClose()
            connect.capsule(WtFlow.MAX_STREAMS_UNI, VarInt.encode(2))
            session.openUni().output.flushAndClose()
            assertFalse(session.closed.isCompleted)
            assertEquals(
                2L,
                withContext((session as WtSessionImpl).dispatcherForTest) { assertNotNull(session.flow).peerMaxStreamsForTest(false) },
            )
        }

    /** Section 5.4: "Endpoints MUST treat receipt of a WT_MAX_STREAM_DATA or a WT_STREAM_DATA_BLOCKED capsule as a session error". */
    @Test fun negative_wtMaxStreamDataIsASessionError() =
        rawFlowTest { _, _, connect, session ->
            connect.capsule(WtFlow.MAX_STREAM_DATA, VarInt.encode(4) + VarInt.encode(1000))
            assertFlowControlClose(connect, session)
        }

    @Test fun negative_wtStreamDataBlockedIsASessionError() =
        rawFlowTest(clientSettings = wtClientSettings) { _, _, connect, session ->
            // also without flow control: these are no flow-control capsules of section 5.6, and never used over HTTP/3
            connect.capsule(WtFlow.STREAM_DATA_BLOCKED, VarInt.encode(4) + VarInt.encode(1000))
            assertFlowControlClose(connect, session)
        }

    /** A flow-control capsule whose value is not one variable-length integer is malformed (H3_MESSAGE_ERROR). */
    @Test fun negative_malformedFlowControlCapsule() =
        rawFlowTest { _, _, connect, session ->
            connect.capsule(WtFlow.MAX_DATA, VarInt.encode(200_000) + byteArrayOf(1))
            assertEquals(Http3ErrorCode.MESSAGE_ERROR, resetCode(connect))
            withTimeout(5.seconds) { session.closed.await() }
        }

    /**
     * Section 5.1: "if flow control is not enabled, an endpoint MUST ignore receipt of any flow control capsules": one that
     * would close a session with flow control changes nothing here.
     */
    @Test fun flowControlCapsulesIgnoredWithoutFlowControl() =
        virtualFlowTest(clientSettings = wtClientSettings) { _, raw, connect, session ->
            assertNull(session.flow)
            connect.capsule(WtFlow.MAX_DATA, VarInt.encode(0))
            connect.capsule(WtFlow.MAX_STREAMS_UNI, VarInt.encode((1L shl 60) + 1))
            raw.uni(StreamType.WT_UNI, VarInt.encode(connect.id) + "on".encodeToByteArray(), fin = true)
            assertEquals(
                "on",
                session
                    .acceptUni()
                    .input
                    .readAllBytes()
                    .decodeToString(),
            )
            // the capsules came on another stream: one after them says that they were read
            connect.capsule(WT_DRAIN_SESSION, ByteArray(0))
            withTimeout(PROMPT) { session.drainRequested.first { it } }
            assertFalse(session.closed.isCompleted)
        }

    /**
     * Section 3.2: "A client MUST close the connection with H3_SETTINGS_ERROR if the SETTINGS frame received in the
     * resumed connection reduces any flow control values from the cached previous values": the stored settings check
     * covers them.
     */
    @Test fun negative_resumedSettingsThatLowerFlowControlAreIncompatible() {
        val stored =
            mapOf(
                SettingsId.WT_ENABLED_DRAFT16 to 1L,
                SettingsId.WT_INITIAL_MAX_DATA to 1000L,
                SettingsId.WT_INITIAL_MAX_STREAMS_BIDI to 10L,
            )
        assertNull(StoredSettings.incompatibility(stored, stored))
        assertNotNull(StoredSettings.incompatibility(stored, stored + (SettingsId.WT_INITIAL_MAX_DATA to 999L)))
        assertNotNull(StoredSettings.incompatibility(stored, stored + (SettingsId.WT_INITIAL_MAX_STREAMS_BIDI to 9L)))
        assertNotNull(StoredSettings.incompatibility(stored, stored - SettingsId.WT_INITIAL_MAX_STREAMS_BIDI))
        assertNull(StoredSettings.incompatibility(stored, stored + (SettingsId.WT_INITIAL_MAX_STREAMS_UNI to 5L)))
    }

    /**
     * Section 3.2: "If the server accepts 0-RTT, the server MUST NOT reduce these initial flow control values": they are
     * bound into the server's tickets, so a server whose values changed accepts no early data.
     */
    @Test fun negative_serverTicketsBindTheFlowControlValues() {
        val ctx = wtOn.earlyDataContext()
        assertFalse(ctx.contentEquals(wtLimits(data = 1).earlyDataContext()))
        assertFalse(ctx.contentEquals(wtLimits(bidi = 1).earlyDataContext()))
        assertFalse(ctx.contentEquals(wtLimits(uni = 1).earlyDataContext()))
        assertFalse(
            ctx.contentEquals(
                wtOn
                    .toBuilder()
                    .apply { webTransport { maxSessions = 2 } }
                    .build()
                    .earlyDataContext(),
            ),
        )
        assertContentEquals(ctx, wtLimits().earlyDataContext())
    }
}

/** Waits until the body bytes [client] counted as sent on [cs] equal what [server] counted as received on [ss]. */
internal suspend fun awaitAgreement(
    client: Http3Connection,
    cs: WebTransportSession,
    server: Http3Connection,
    ss: WebTransportSession,
) {
    val f1 = assertNotNull(cs.flow)
    val f2 = assertNotNull(ss.flow)
    withTimeout(5.seconds) {
        while (true) {
            val seen = f1.changesForTest.value to f2.changesForTest.value
            val sent = withContext(client.session.dispatcher) { f1.sendDataForTest.second }
            val received = withContext(server.session.dispatcher) { f2.receiveDataForTest.second }
            if (sent == received) return@withTimeout
            combine(f1.changesForTest, f2.changesForTest) { a, b -> a to b }.first { it != seen }
        }
    }
}
