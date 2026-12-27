// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class)

package io.kuicksilver.http3.webtransport

import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.H3Fixtures
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.WebTransportException
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.frame.FrameType
import io.kuicksilver.http3.frame.StreamType
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.runtime.H3Session
import io.kuicksilver.http3.runtime.PROMPT
import io.kuicksilver.http3.runtime.RawPeer
import io.kuicksilver.http3.runtime.atMost
import io.kuicksilver.http3.runtime.awaitCondition
import io.kuicksilver.http3.runtime.awaitOutputStopped
import io.kuicksilver.http3.runtime.h3Test
import io.kuicksilver.http3.runtime.inOneBatch
import io.kuicksilver.http3.runtime.peerMayHaveClosed
import io.kuicksilver.http3.runtime.readVarInt
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webTransport
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.awaitSendStopped
import io.kuicksilver.quic.sendCredit
import io.kuicksilver.quic.sentToConnection
import io.kuicksilver.testkit.VirtualTestScope
import io.kuicksilver.testkit.virtualTest
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.yield
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

private fun capsule(
    type: Long,
    value: ByteArray,
) = VarInt.encode(type) + VarInt.encode(value.size.toLong()) + value

private fun closeValue(
    code: Long,
    reason: ByteArray,
) = byteArrayOf((code ushr 24).toByte(), (code ushr 16).toByte(), (code ushr 8).toByte(), code.toByte()) + reason

/** A raw client with an accepted session: the CONNECT stream (its 200 read) and the server's session. */
private class RawSession(
    val raw: RawPeer,
    val connect: QuicStream,
    val server: WebTransportSession,
    val serverConnection: Http3Connection,
) {
    /** Capsules from the raw client, in DATA frames on the CONNECT stream. */
    suspend fun send(vararg capsules: ByteArray) {
        peerMayHaveClosed {
            connect.output.writeFully(raw.data(capsules.reduce { a, b -> a + b }))
            connect.output.flush()
        }
    }
}

private suspend fun CoroutineScope.rawSession(
    q: QuicPair,
    clientQuic: QuicConfig = H3Fixtures.quic,
): RawSession {
    val (c, s) = q.connect(clientQuic)
    val server = Http3Connection.server(s, wtOn)
    val raw = RawPeer(c)
    raw.openControl(wtClientSettings)
    val accepted = CompletableDeferred<WebTransportSession>()
    launch { accepted.complete(server.acceptRequest().acceptWebTransport()) }
    val st = c.openBidi()
    st.output.writeFully(raw.wtConnect(st))
    st.output.flush()
    assertEquals("200", readHeaders(st)[":status"])
    return RawSession(raw, st, withTimeout(PROMPT) { accepted.await() }, server)
}

class WebTransportCloseTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    /** Section 6: WT_CLOSE_SESSION with a code and a reason, then FIN; both sides see the same close. */
    @Test fun closeSendsCapsuleThenFin() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                client.close(42, "bye")
                val seen = withTimeout(PROMPT) { server.closed.await() }
                assertEquals(42L, seen.code)
                assertEquals("bye", seen.reason)
                assertNull(seen.cause)
                assertEquals(42L, client.closed.await().code)
            }
        }

    /** Both directions of the CONNECT end, so the connection's one session slot is free for the next one (section 5.1). */
    @Test fun closeFreesTheSlot() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                repeat(3) { round ->
                    val (client, server) = sessions(p)
                    if (round % 2 == 0) client.close(1, "client") else server.close(2, "server")
                    withTimeout(PROMPT) {
                        client.closed.await()
                        server.closed.await()
                    }
                    withTimeout(PROMPT) {
                        p.client.session.wtIdle
                            .first { it }
                    } // the client's slot
                    withTimeout(PROMPT) {
                        p.server.session.wtIdle
                            .first { it }
                    } // the server's slot
                }
            }
        }

    @Test fun finWithoutCapsuleIsCodeZero() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                r.connect.output.flushAndClose()
                val seen = withTimeout(PROMPT) { r.server.closed.await() }
                assertEquals(0L, seen.code)
                assertEquals("", seen.reason)
                assertNull(seen.cause)
                r.connect.input.readAllBytes() // the server ends its side too: a clean FIN, no capsule needed
            }
        }

    /** A close capsule the peer gives no credit for: the CONNECT stream is reset once the close timeout ran out. */
    @Test fun negative_aCloseCapsuleThatCannotLeaveResetsTheConnectStream() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val window =
                    H3Fixtures.quic
                        .toBuilder()
                        .apply {
                            flowControl {
                                initialStreamWindow = 1024
                                maxStreamWindow = 1024
                            }
                        }.build()
                val r = rawSession(q, window)
                val session = r.server as WtSessionImpl
                val from = elapsed
                val closing = launch { session.close(7, "r".repeat(1024)) } // the capsule is longer than the window
                pass(5.seconds - 1.milliseconds)
                assertEquals(0, session.connectResetsForTest)
                pass(1.milliseconds)
                assertEquals(1, session.connectResetsForTest)
                assertEquals(Http3ErrorCode.WT_SESSION_GONE, resetCode(r.connect))
                closing.join()
                assertEquals(10.seconds, elapsed - from, "as long again for the peer's FIN, which does not come")
            }
        }

    /** Section 6: the session's streams are reset and stopped with WT_SESSION_GONE; nothing new opens. */
    @Test fun closeResetsAllStreamsSessionGone() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                val wtStream = r.raw.quic.wtBidi(r.connect.id, "hi".encodeToByteArray(), fin = false)
                val accepted = withTimeout(PROMPT) { r.server.acceptBidi() }
                val from = elapsed
                val closing = launch { r.server.close(5, "done") }
                assertEquals(Http3ErrorCode.WT_SESSION_GONE, resetCode(wtStream))
                assertIs<WebTransportException.SessionClosed>(runCatching { r.server.openUni() }.exceptionOrNull())
                assertIs<WebTransportException.SessionClosed>(runCatching { r.server.acceptBidi() }.exceptionOrNull())
                assertIs<WebTransportException.SessionClosed>(runCatching { r.server.receiveDatagram() }.exceptionOrNull())
                assertTrue(accepted.streamId == wtStream.id)
                // the peer's FIN on the CONNECT stream does not come: the server stops the stream once the close timeout ran out
                val stopped = async { r.connect.awaitSendStopped() to elapsed }
                closing.join()
                assertEquals(5.seconds, elapsed - from)
                assertEquals(Http3ErrorCode.WT_SESSION_GONE to 5.seconds, stopped.await().let { (code, at) -> code to at - from })
            }
        }

    /**
     * Section 6: "Upon learning that the session has been terminated, the endpoint MUST reset the send side and abort
     * reading on the receive side of all unidirectional and bidirectional streams associated with the session (see Section
     * 2.4 of [RFC9000]) using the WT_SESSION_GONE error code". Aborting reading is STOP_SENDING: the peer's sending side
     * of a session stream sees it, for a bidirectional and a unidirectional stream alike.
     */
    @Test fun negative_closeStopsThePeersSendingWithSessionGone() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                val bidi = r.raw.quic.wtBidi(r.connect.id, "hi".encodeToByteArray(), fin = false)
                withTimeout(PROMPT) { r.server.acceptBidi() }
                val uni = r.raw.uni(StreamType.WT_UNI, VarInt.encode(r.connect.id) + "u".encodeToByteArray())
                withTimeout(PROMPT) { r.server.acceptUni() }
                launch { r.server.close(5, "done") }
                assertEquals(Http3ErrorCode.WT_SESSION_GONE, awaitOutputStopped(bidi))
                assertEquals(Http3ErrorCode.WT_SESSION_GONE, awaitOutputStopped(uni))
            }
        }

    /**
     * The same section 6 rule for the peer's streams the application has not accepted yet: they are associated with the
     * session too, so each is stopped, and a bidirectional one also reset, with WT_SESSION_GONE.
     */
    @Test fun negative_closeEndsUnacceptedStreamsWithSessionGone() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                val bidi = r.raw.quic.wtBidi(r.connect.id, "hi".encodeToByteArray(), fin = false)
                val uni = r.raw.uni(StreamType.WT_UNI, VarInt.encode(r.connect.id) + "u".encodeToByteArray())
                val impl = r.server as WtSessionImpl
                awaitCondition("both streams waiting for an accept") {
                    withContext(r.serverConnection.session.dispatcher) { impl.waitingForTest } == 2
                }
                launch { r.server.close(5, "done") }
                assertEquals(Http3ErrorCode.WT_SESSION_GONE, awaitOutputStopped(bidi))
                assertEquals(Http3ErrorCode.WT_SESSION_GONE, resetCode(bidi))
                assertEquals(Http3ErrorCode.WT_SESSION_GONE, awaitOutputStopped(uni))
            }
        }

    /**
     * Section 6: once the session is terminated the endpoint "MUST NOT ... open any new streams". An opening that waits for
     * the peer's QUIC stream credit (a session without WebTransport flow control: only the transport limits it) ends with
     * the session instead of waiting for credit that may never come.
     */
    @Test fun negative_anOpeningWaitingForStreamCreditEndsWithTheSession() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r =
                    rawSession(
                        q,
                        io.kuicksilver.quic.quicConfig {
                            expert { resetStreamAt = true }
                            maxBidiStreams = 0 // the server may open no bidirectional stream
                        },
                    )
                val opening = async(start = CoroutineStart.UNDISPATCHED) { runCatching { r.server.openBidi() } }
                launch { r.server.close(5, "done") }
                val e = withTimeout(PROMPT) { opening.await() }.exceptionOrNull()
                assertIs<WebTransportException.SessionClosed>(e)
            }
        }

    /**
     * Section 6: "Upon learning that the session has been terminated, the endpoint MUST reset the send side and abort
     * reading on the receive side of all unidirectional and bidirectional streams associated with the session". A stream
     * whose header still waits for the peer's QUIC credit is one of them: it ends with the session, and nothing of the opening
     * stays behind.
     */
    @Test fun negative_aStreamWhoseHeaderWaitsForCreditEndsWithTheSession() = headerWaitingForCredit(bidi = true)

    @Test fun negative_aUniStreamWhoseHeaderWaitsForCreditEndsWithTheSession() = headerWaitingForCredit(bidi = false)

    /** The same with a part of the header sent already. */
    @Test fun negative_aStreamWhoseHeaderWentInPartEndsWithTheSession() = headerWaitingForCredit(bidi = true, sent = 1)

    /** The same for an opening whose caller gave up before: the header still goes for the count, until the session ends. */
    @Test fun negative_aGivenUpOpeningWhoseHeaderWaitsForCreditEndsWithTheSession() = headerWaitingForCredit(bidi = true, giveUp = true)

    /**
     * The server opens a stream whose header waits for credit with [sent] bytes of it gone, and the client closes the
     * session: the stream is reset and stopped, and the opening ends while the connection lives. With nothing sent the
     * client's connection credit is used up ([useUpConnectionCredit]); else the client grants [sent] bytes of every stream.
     */
    private fun headerWaitingForCredit(
        bidi: Boolean,
        sent: Long = 0,
        giveUp: Boolean = false,
    ) = virtualTest {
        QuicPair.open(H3Fixtures.quic).useScoped { q ->
            val r = rawSession(q, if (sent == 0L) smallConnectionWindow else streamWindow(sent))
            val session = r.server as WtSessionImpl
            val filler = if (sent == 0L) useUpConnectionCredit(r.serverConnection.quic) else null
            val opened = CompletableDeferred<QuicStream>()
            val unit = CompletableDeferred<kotlinx.coroutines.Job>()
            session.streamOpenedForTest = { opened.complete(it) }
            session.openLaunchedForTest = { unit.complete(it) }
            val opening = async { runCatching { if (bidi) session.openBidi() else session.openUni() } }
            val st = withTimeout(PROMPT) { opened.await() }
            awaitCondition("the header's first bytes") { st.sentToConnection() == sent }
            assertFalse(unit.await().isCompleted)
            if (giveUp) opening.cancel()
            r.send(capsule(0x2843, closeValue(1, "done".encodeToByteArray())))
            withTimeout(PROMPT) { unit.await().join() }
            if (!giveUp) assertIs<WebTransportException.SessionClosed>(opening.await().exceptionOrNull())
            assertFalse(r.serverConnection.closed.isCompleted)
            // the peer learns of the end: the stream it sees was reset, and its own side stopped
            var seen: QuicStream
            do seen = withTimeout(PROMPT) { r.raw.quic.acceptStream() } while (seen.id != st.id)
            assertEquals(Http3ErrorCode.WT_SESSION_GONE, resetCode(seen))
            if (bidi) assertEquals(Http3ErrorCode.WT_SESSION_GONE, awaitOutputStopped(seen))
            filler?.cancel()
        }
    }

    /** A client that grants 50 000 bytes of the connection, and more only once it read half of them. */
    private val smallConnectionWindow =
        io.kuicksilver.quic.quicConfig {
            expert { resetStreamAt = true }
            flowControl { initialConnectionWindow = 50_000 }
            flowControl { maxConnectionWindow = 50_000 }
        }

    /** A client that grants [window] bytes of a stream, and more only as it reads them. */
    private fun streamWindow(window: Long) =
        io.kuicksilver.quic.quicConfig {
            expert { resetStreamAt = true }
            flowControl { initialStreamWindow = window }
            flowControl { maxStreamWindow = window }
        }

    /**
     * Uses up the credit the client gave [quic], on a stream the client leaves unread, so no more comes. The write offers
     * more than the credit and takes all there is, whatever the connection's own streams take of it at the same time; it
     * waits for the rest until the returned job is cancelled or the connection ends.
     */
    private suspend fun CoroutineScope.useUpConnectionCredit(quic: io.kuicksilver.quic.QuicConnection): kotlinx.coroutines.Job {
        val filler = quic.openUni()
        val writing =
            launch {
                runCatching {
                    filler.output.writeFully(VarInt.encode(0x21) + ByteArray(60_000)) // a reserved stream type
                    filler.output.flush()
                }
            }
        awaitCondition("the connection's credit used up") { filler.sendCredit() == 0L }
        return writing
    }

    /**
     * The session ends just as a stream's header is about to be written, with credit for it: the header goes whole, then
     * the reset that keeps it (section 4.4), so the peer can tell which session the stream belonged to.
     */
    @Test fun aHeaderTheTransportTakesGoesWholeAsTheSessionEnds() =
        virtualTest {
            for (bidi in listOf(true, false)) {
                QuicPair.open(H3Fixtures.quic).useScoped { q ->
                    val r = rawSession(q)
                    val session = r.server as WtSessionImpl
                    val opened = CompletableDeferred<QuicStream>()
                    val unit = CompletableDeferred<kotlinx.coroutines.Job>()
                    session.streamOpenedForTest = {
                        // on the session's dispatcher, so the close is taken note of before this returns
                        r.serverConnection.session.scope
                            .launch(start = CoroutineStart.UNDISPATCHED) { session.close(3, "") }
                        assertTrue(session.closed.isCompleted)
                        opened.complete(it)
                    }
                    session.openLaunchedForTest = { unit.complete(it) }
                    val opening = async { runCatching { if (bidi) session.openBidi() else session.openUni() } }
                    val st = withTimeout(PROMPT) { opened.await() }
                    withTimeout(PROMPT) { unit.await().join() }
                    assertIs<WebTransportException.SessionClosed>(opening.await().exceptionOrNull())
                    var seen: QuicStream
                    do seen = withTimeout(PROMPT) { r.raw.quic.acceptStream() } while (seen.id != st.id)
                    assertEquals(if (bidi) FrameType.WT_STREAM else StreamType.WT_UNI, seen.readVarInt())
                    assertEquals(session.sessionId, seen.readVarInt())
                    assertEquals(Http3ErrorCode.WT_SESSION_GONE, resetCode(seen))
                }
            }
        }

    /** The connection's end ends the opening too, with the connection's reason for the caller, and nothing waits on. */
    @Test fun negative_anOpeningWhoseHeaderWaitsEndsWithTheConnection() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q, smallConnectionWindow)
                val session = r.server as WtSessionImpl
                useUpConnectionCredit(r.serverConnection.quic)
                val unit = CompletableDeferred<kotlinx.coroutines.Job>()
                val opened = CompletableDeferred<QuicStream>()
                session.streamOpenedForTest = { opened.complete(it) }
                session.openLaunchedForTest = { unit.complete(it) }
                val opening = async { runCatching { session.openUni() } }
                withTimeout(PROMPT) { opened.await() }
                r.raw.quic.close(0, "gone")
                withTimeout(PROMPT) { unit.await().join() }
                assertTrue(withTimeout(PROMPT) { opening.await() }.isFailure)
            }
        }

    @Test fun negative_closeReasonOver1024IsMessageError() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                r.send(capsule(0x2843, closeValue(1, ByteArray(1025) { 'a'.code.toByte() })))
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, resetCode(r.connect))
                assertIs<io.kuicksilver.http3.Http3Exception.MessageError>(withTimeout(PROMPT) { r.server.closed.await() }.cause)
            }
        }

    @Test fun negative_closeReasonInvalidUtf8IsMessageError() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                r.send(capsule(0x2843, closeValue(1, byteArrayOf(0xc3.toByte(), 0x28))))
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, resetCode(r.connect))
            }
        }

    @Test fun negative_dataAfterCloseCapsuleIsMessageError() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                r.send(capsule(0x2843, closeValue(1, "x".encodeToByteArray())), capsule(0x2a, byteArrayOf(1)))
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, resetCode(r.connect))
            }
        }

    @Test fun negative_drainWithValueIsMessageError() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                r.send(capsule(0x78ae, byteArrayOf(1)))
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, resetCode(r.connect))
            }
        }

    /**
     * Section 4.7: the peer's WT_DRAIN_SESSION and an HTTP/3 GOAWAY both ask the application to wind the session down, and
     * so does this side's own drain() (the sending side's application winds down too).
     */
    @Test fun drainCapsuleAndGoAwaySetDrainRequested() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                assertFalse(client.drainRequested.value)
                launch { p.server.goAway() }
                withTimeout(PROMPT) { client.drainRequested.first { it } }
                assertFalse(server.drainRequested.value)
                server.drain()
                assertTrue(server.drainRequested.value, "the side that sent WT_DRAIN_SESSION winds down too")
                withTimeout(PROMPT) { client.drainRequested.first { it } }
            }
        }

    /** The peer sees WT_DRAIN_SESSION; the sender's own flag is set at once. */
    @Test fun ownDrainSetsBothFlags() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, server) = sessions(p)
                client.drain()
                assertTrue(client.drainRequested.value)
                withTimeout(PROMPT) { server.drainRequested.first { it } }
            }
        }

    /** Section 5.1: without negotiated flow control its capsules are ignored. */
    @Test fun flowControlCapsulesIgnoredWhenDisabled() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                r.send(capsule(0x190B4D3D, VarInt.encode(1000)), capsule(0x190B4D3F, VarInt.encode(10)))
                r.send(capsule(0x2843, closeValue(5, "x".encodeToByteArray())))
                val seen = withTimeout(PROMPT) { r.server.closed.await() }
                assertEquals(5L to "x", seen.code to seen.reason)
            }
        }

    /**
     * Firefox (neqo) closes a WebTransport session with WT_CLOSE_SESSION and FIN in one packet and, its dedicated
     * connection then being idle, CONNECTION_CLOSE(H3_NO_ERROR) in the next. Both arrive before the server reads the
     * stream: the session still ends with the capsule's code and reason, not as a lost connection.
     */
    @Test fun closeCapsuleRightBeforeConnectionCloseKeepsItsCode() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                val held = ArrayList<Triple<InetSocketAddress, InetSocketAddress, ByteArray>>()
                q.net.drop = { from, to, bytes -> to == q.server.localAddress && held.add(Triple(from, to, bytes)) }
                r.connect.output.writeFully(r.raw.data(capsule(0x2843, closeValue(7, "bye".encodeToByteArray()))))
                r.connect.output.flushAndClose()
                r.raw.quic.close(Http3ErrorCode.NO_ERROR, "")
                q.net.drop = null
                // with null crypto the payload is plain: the capsule's STREAM frame was sent, before the close
                val capsuleBytes = capsule(0x2843, closeValue(7, "bye".encodeToByteArray()))
                val carrying = held.indexOfFirst { (_, _, d) -> d.asList().windowed(capsuleBytes.size).any { it == capsuleBytes.asList() } }
                assertTrue(carrying in 0 until held.size - 1, "the capsule in datagram $carrying of ${held.size}")
                for ((from, to, bytes) in held) q.net.deliver(from, to, bytes) // back to back, in the order sent
                val seen = withTimeout(PROMPT) { r.server.closed.await() }
                assertEquals(7L to "bye", seen.code to seen.reason, "closed with $seen")
            }
        }

    /**
     * The same from a peer that sends no FIN before its CONNECTION_CLOSE: the capsule came whole and before the connection
     * was lost, so the session ends with it (draft-ietf-webtrans-http3-16 section 6), not with (0, "").
     */
    @Test fun closeCapsuleWithoutFinRightBeforeConnectionCloseKeepsItsCode() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                q.inOneBatch(q.server.localAddress) {
                    r.connect.output.writeFully(r.raw.data(capsule(0x2843, closeValue(7, "bye".encodeToByteArray()))))
                    r.connect.output.flush()
                    r.raw.quic.close(Http3ErrorCode.NO_ERROR, "")
                }
                val seen = withTimeout(PROMPT) { r.server.closed.await() }
                assertEquals(7L to "bye", seen.code to seen.reason, "closed with $seen")
                assertNull(seen.cause)
            }
        }

    /**
     * The capsule readers of a session run late (a loaded host, a paused VM): the grace that readers of the peer's streams
     * get once the connection is lost (`H3Session.DRAIN_GRACE`) is over before they reach the WT_CLOSE_SESSION that arrived
     * ahead of the CONNECTION_CLOSE. They wait for nothing but the stream's input and each other, so the grace is not
     * theirs: the session still ends with the capsule's code. Seen as (0, "", H3_NO_ERROR from Peer) on a Windows VM
     * under load.
     */
    @Test fun negative_closeCapsuleReadAfterTheDrainGraceKeepsItsCode() = virtualTest { closeCapsuleReadAfterTheGrace(fin = true) }

    /**
     * The same with the CONNECT stream cut short: the capsule came, its FIN did not. The stream's own reader ends with the
     * lost connection then, and the capsule it took before that is still read.
     */
    @Test fun negative_closeCapsuleWithoutFinReadAfterTheDrainGraceKeepsItsCode() =
        virtualTest {
            closeCapsuleReadAfterTheGrace(
                fin = false,
            )
        }

    private suspend fun closeCapsuleReadAfterTheGrace(fin: Boolean) {
        QuicPair.open(H3Fixtures.quic).useScoped { q ->
            val r = rawSession(q)
            val session = r.serverConnection.session
            var graces = 0
            val atCapsule = CompletableDeferred<Unit>()
            // the grace is over as soon as the capsule reader holds the close capsule
            session.drainTimer = {
                graces++
                atCapsule.await()
            }
            // and the reader is held there until the session took note of the lost connection and, a turn of its
            // dispatcher later, the grace ran out and cut the readers it covers
            (r.server as WtSessionImpl).beforeCapsuleForTest = { type ->
                if (type == 0x2843L) {
                    atCapsule.complete(Unit)
                    session.closed.join()
                    yield()
                    yield()
                }
            }
            val held = ArrayList<Triple<InetSocketAddress, InetSocketAddress, ByteArray>>()
            q.net.drop = { from, to, bytes -> to == q.server.localAddress && held.add(Triple(from, to, bytes)) }
            r.connect.output.writeFully(r.raw.data(capsule(0x2843, closeValue(7, "bye".encodeToByteArray()))))
            if (fin) r.connect.output.flushAndClose() else r.connect.output.flush()
            r.raw.quic.close(Http3ErrorCode.NO_ERROR, "")
            q.net.drop = null
            for ((from, to, bytes) in held) q.net.deliver(from, to, bytes)
            val seen = withTimeout(PROMPT) { r.server.closed.await() }
            assertEquals(7L to "bye", seen.code to seen.reason, "closed with $seen")
            assertNull(seen.cause)
            // the premise: a grace did run out meanwhile (the control and QPACK stream readers are under it)
            assertEquals(1, withContext(session.dispatcher) { graces })
        }
    }

    /**
     * The capsule readers have no deadline once the connection is lost: they must end by themselves, with the CONNECT
     * stream's input, or the session's coroutines would never end. With a grace that never runs out and no capsule at
     * all, the session still reports the lost connection and all of its coroutines end.
     */
    @Test fun negative_capsuleReadersEndWithTheLostConnectionByThemselves() =
        virtualTest {
            QuicPair.open(H3Fixtures.quic).useScoped { q ->
                val r = rawSession(q)
                val session = r.serverConnection.session
                session.drainTimer = { awaitCancellation() }
                r.raw.quic.close(Http3ErrorCode.NO_ERROR, "")
                val seen = withTimeout(PROMPT) { r.server.closed.await() }
                assertEquals(0L to "", seen.code to seen.reason)
                assertTrue(seen.cause != null, "closed with $seen")
                withTimeout(PROMPT) { session.job.join() }
            }
        }

    @Test fun closeInfoOnConnectionLoss() =
        virtualTest {
            H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
                val (client, _) = sessions(p)
                p.server.close()
                val seen = withTimeout(PROMPT) { client.closed.await() }
                assertTrue(seen.cause != null)
            }
        }

    /** A close() cancelled right after it began (a caller's timeout) still ends the session completely. */
    @Test fun cancelledCloseStillEndsTheSession() =
        virtualTest {
            cancelledClose { _, close ->
                val closing = launch(start = CoroutineStart.UNDISPATCHED) { close() }
                closing.cancel()
            }
        }

    /**
     * The same with real threads: another one cancels the close before the session's dispatcher, busy with something else, came
     * to it.
     */
    @Test fun closeCancelledFromAnotherThreadStillEndsTheSession() =
        h3Test {
            cancelledClose { session, close ->
                val busy = CompletableDeferred<Unit>()
                val cancelled = CompletableDeferred<Unit>()
                session.scope.launch {
                    busy.complete(Unit)
                    while (!cancelled.isCompleted) {
                        // holds the dispatcher: a suspension would let the close in
                    }
                }
                busy.await()
                val closing = launch(start = CoroutineStart.UNDISPATCHED) { close() }
                try {
                    withContext(Dispatchers.Default) { closing.cancel() }
                } finally {
                    cancelled.complete(Unit)
                }
            }
        }

    private suspend fun cancelledClose(cancel: suspend CoroutineScope.(H3Session, close: suspend () -> Unit) -> Unit) {
        val bound = atMost(5.seconds)
        H3Pair.open(clientSettings = wtOn, serverSettings = wtOn).useScoped { p ->
            val (client, server) = sessions(p)
            cancel(p.client.session) { client.close(3, "cancelled") }
            assertEquals(3L, withTimeout(bound) { server.closed.await() }.code) // the capsule went out
            assertIs<WebTransportException.SessionClosed>(
                runCatching { withTimeout(bound) { client.receiveDatagram() } }.exceptionOrNull(),
            )
            withTimeout(bound) {
                p.client.session.wtIdle
                    .first { it }
            }
            withTimeout(bound) {
                p.server.session.wtIdle
                    .first { it }
            }
        }
    }
}
