// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.http3.runtime

import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Role
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.frame.ControlFrames
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.withTimeout
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Starting HTTP/3 on a peer whose transport parameters allow fewer than the three unidirectional streams HTTP/3 needs
 * (RFC 9114 section 6.2: "the transport parameters sent by both clients and servers MUST allow the peer to create at least
 * three unidirectional streams"). Opening our critical streams waits for stream credit; such a peer never gives it.
 */
class SessionStartTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /**
     * The server side returns at once (its accept loop must never wait on one peer) and closes the connection with
     * H3_GENERAL_PROTOCOL_ERROR once the critical streams could not be opened in time. It waited forever in `openUni`.
     */
    @Test fun negative_serverStartDoesNotWaitForUniStreamCredit() =
        virtualTest {
            QuicPair.open().use { q ->
                val (c, s) = q.connect(clientQuic = quicConfig { expert { maxUniStreams = 2 } })
                val began = elapsed
                val server =
                    withTimeout(PROMPT) {
                        Http3Connection.start(s, Http3Role.Server, Http3Settings.Default, criticalStreamsDeadline = 100.milliseconds)
                    }
                val local = assertIs<Http3Exception.Protocol>(server.closed.await())
                assertEquals(100.milliseconds, elapsed - began, "the deadline of the critical streams")
                assertEquals(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, local.h3Code)
                assertEquals(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, peerSawClose(c))
            }
        }

    /**
     * A peer whose transport parameters allow the three streams is not held to the deadline, on either side: a deadline
     * there measured only this host's own progress, and a loaded host (a Windows VM beside a busy machine) closed its
     * connections to healthy peers with "control and QPACK streams not open after 3s". A zero deadline stands for a host
     * that cannot open and write the streams in any time: both sides still start and exchange SETTINGS.
     */
    @Test fun negative_healthyPeerIsNotHeldToTheDeadline() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { expert { maxUniStreams = 3 } }).use { q ->
                val (c, s) = q.connect(clientQuic = quicConfig { expert { maxUniStreams = 3 } }) // exactly the three RFC 9114 asks for
                val server = Http3Connection.start(s, Http3Role.Server, Http3Settings.Default, criticalStreamsDeadline = Duration.ZERO)
                val client =
                    withTimeout(10.seconds) {
                        Http3Connection.start(c, Http3Role.Client, Http3Settings.Default, criticalStreamsDeadline = Duration.ZERO)
                    }
                withTimeout(10.seconds) { client.session.awaitPeerSettings() }
                withTimeout(10.seconds) { server.session.awaitPeerSettings() }
                assertEquals(false, server.closed.isCompleted)
                assertEquals(false, client.closed.isCompleted)
            }
        }

    /** The negative control: with a zero deadline a peer that allows two streams still fails the start at once. */
    @Test fun negative_zeroDeadlineStillEndsAPeerWithoutUniStreamCredit() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { expert { maxUniStreams = 2 } }).use { q ->
                val (c, _) = q.connect()
                val e =
                    assertFailsWith<Http3Exception.Protocol> {
                        withTimeout(10.seconds) {
                            Http3Connection.start(c, Http3Role.Client, Http3Settings.Default, criticalStreamsDeadline = Duration.ZERO)
                        }
                    }
                assertEquals(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, e.h3Code)
            }
        }

    /** The client side fails with the connection's error instead of hanging the caller of `connect`. */
    @Test fun negative_clientStartFailsWithoutUniStreamCredit() =
        virtualTest {
            QuicPair.open(serverQuic = quicConfig { expert { maxUniStreams = 2 } }).use { q ->
                val (c, s) = q.connect()
                val began = elapsed
                val e =
                    assertFailsWith<Http3Exception.Protocol> {
                        withTimeout(10.seconds) {
                            Http3Connection.start(c, Http3Role.Client, Http3Settings.Default, criticalStreamsDeadline = 100.milliseconds)
                        }
                    }
                assertEquals(100.milliseconds, elapsed - began, "the deadline of the critical streams")
                assertEquals(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, e.h3Code)
                assertEquals(Http3ErrorCode.GENERAL_PROTOCOL_ERROR, peerSawClose(s))
            }
        }

    /**
     * A server that is stopping sends GOAWAY before the client's own SETTINGS went out (here held back by the server's
     * stream credit), and the idle client closes at once (RFC 9114 section 5.2). Starting the client is not a failure of
     * the handshake or the protocol: the connection is returned with the GOAWAY, and a request on it fails with the
     * retry-safe [Http3Exception.RequestNotProcessed], never with the client's own H3_NO_ERROR close.
     */
    @Test fun goAwayBeforeTheClientSettingsLeaveRefusesRequestsAsNotProcessed() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { expert { maxUniStreams = 2 } }).use { q ->
                val (c, s) = q.connect()
                val raw = RawPeer(s)
                raw.openControl()
                raw.control.output.writeFully(raw.frame(FrameType.GOAWAY, ControlFrames.goAwayPayload(0)))
                raw.control.output.flush()
                val client = withTimeout(10.seconds) { Http3Connection.client(c) }
                assertEquals(0L, client.goAwayReceived.value)
                assertFailsWith<Http3Exception.RequestNotProcessed> { withTimeout(10.seconds) { client.request(get()) } }
            }
        }

    /**
     * RFC 9114 section 5.2 lets a stopping server close at once after its GOAWAY ("it MAY initiate an immediate closure of
     * the connection. An endpoint that completes a graceful shutdown SHOULD use the H3_NO_ERROR error code"). Its
     * H3_NO_ERROR close can come before the client's own idle close; here the client's waits until the transport is gone.
     * That graceful end is no failure of the start either: the connection is returned and requests are not processed.
     */
    @Test fun peerNoErrorCloseAfterGoAwayRefusesRequestsAsNotProcessed() =
        h3Test {
            val idleCloseDue = CompletableDeferred<Unit>()
            try {
                QuicPair.open(serverQuic = quicConfig { expert { maxUniStreams = 2 } }).use { q ->
                    val (c, s) = q.connect()
                    // only this test's client: a session of another test still closing never runs the JVM-wide hook
                    H3Session.beforeIdleCloseForTest = {
                        if (it.quic === c) {
                            idleCloseDue.complete(Unit) // the client read the GOAWAY and is about to close idle
                            // until the session itself saw the transport's end, not only the transport: when this thread
                            // is descheduled right here, the transport can end before the wait starts, and the idle close
                            // that follows ran ahead of the session's own handling of the end, still queued behind it
                            it.closed.await()
                        }
                    }
                    val raw = RawPeer(s)
                    raw.openControl()
                    raw.control.output.writeFully(raw.frame(FrameType.GOAWAY, ControlFrames.goAwayPayload(0)))
                    raw.control.output.flush()
                    val client = async { runCatching { withTimeout(10.seconds) { Http3Connection.client(c) } } }
                    withTimeout(10.seconds) { idleCloseDue.await() }
                    s.close(Http3ErrorCode.NO_ERROR, "")
                    val conn = withTimeout(10.seconds) { client.await() }.getOrThrow()
                    val end = assertIs<Http3Exception.Protocol>(conn.closed.await())
                    assertEquals(Initiator.Peer, end.initiator, "the server's close came first")
                    assertEquals(0L, conn.goAwayReceived.value)
                    assertFailsWith<Http3Exception.RequestNotProcessed> { withTimeout(10.seconds) { conn.request(get()) } }
                }
            } finally {
                H3Session.beforeIdleCloseForTest = null
            }
        }

    /**
     * The same when the server's GOAWAY and its close arrive together and the session handles the close first (review
     * 2026-10-28 quic-h3.md R3): the start does not decide from a GOAWAY the control reader has not parsed yet. Here the
     * client's control reader reaches the GOAWAY and waits until the session saw the transport's end.
     */
    @Test fun peerNoErrorCloseHandledBeforeItsGoAwayStillRefusesRequests() =
        h3Test {
            val goAwayReached = CompletableDeferred<Unit>()
            val startEnded = CompletableDeferred<Unit>()
            try {
                QuicPair.open(serverQuic = quicConfig { expert { maxUniStreams = 2 } }).use { q ->
                    val (c, s) = q.connect()
                    H3Session.startEndedForTest = { if (it.quic === c) startEnded.complete(Unit) }
                    H3Session.beforeControlFrameForTest = { session, type ->
                        if (session.quic === c && type == FrameType.GOAWAY) {
                            goAwayReached.complete(Unit)
                            // the close is handled, and the start has seen it end, before the GOAWAY is
                            startEnded.await()
                        }
                    }
                    val raw = RawPeer(s)
                    raw.openControl()
                    raw.control.output.writeFully(raw.frame(FrameType.GOAWAY, ControlFrames.goAwayPayload(0)))
                    raw.control.output.flush()
                    val client = async { runCatching { withTimeout(10.seconds) { Http3Connection.client(c) } } }
                    withTimeout(10.seconds) { goAwayReached.await() }
                    s.close(Http3ErrorCode.NO_ERROR, "")
                    val conn = withTimeout(10.seconds) { client.await() }.getOrThrow()
                    assertEquals(0L, conn.goAwayReceived.value)
                    assertFailsWith<Http3Exception.RequestNotProcessed> { withTimeout(10.seconds) { conn.request(get()) } }
                }
            } finally {
                H3Session.beforeControlFrameForTest = null
                H3Session.startEndedForTest = null
            }
        }

    /**
     * Only the client's own idle H3_NO_ERROR close after GOAWAY is no failure to report: a server that breaks the protocol
     * after its GOAWAY (a second SETTINGS, RFC 9114 section 7.2.4: "MUST treat receipt of a second SETTINGS frame as a
     * connection error of type H3_FRAME_UNEXPECTED") still makes starting the client fail with that error.
     */
    @Test fun negative_protocolErrorAfterGoAwayFailsTheStart() =
        h3Test {
            QuicPair.open(serverQuic = quicConfig { expert { maxUniStreams = 2 } }).use { q ->
                val (c, s) = q.connect()
                val raw = RawPeer(s)
                raw.openControl()
                // the client closes the connection on the second SETTINGS, which can land before the flush returns
                peerMayHaveClosed {
                    raw.control.output.writeFully(
                        raw.frame(FrameType.GOAWAY, ControlFrames.goAwayPayload(0)) +
                            raw.frame(FrameType.SETTINGS, ByteArray(0)),
                    )
                    raw.control.output.flush()
                }
                val e = assertFailsWith<Http3Exception.Protocol> { withTimeout(10.seconds) { Http3Connection.client(c) } }
                assertEquals(Http3ErrorCode.FRAME_UNEXPECTED, e.h3Code)
                assertEquals(Http3ErrorCode.FRAME_UNEXPECTED, peerSawClose(s))
            }
        }

    /** Exactly three streams is enough: the critical streams open, and the GREASE stream after them is optional. */
    @Test fun threeUniStreamsAreEnough() =
        h3Test {
            QuicPair.open().use { q ->
                val (c, s) = q.connect(clientQuic = quicConfig { expert { maxUniStreams = 3 } })
                val client = Http3Connection.client(c)
                val server = withTimeout(10.seconds) { Http3Connection.server(s) }
                withTimeout(10.seconds) { client.session.awaitPeerSettings() }
                assertEquals(false, server.closed.isCompleted)
                client.close()
                server.close()
            }
        }
}
