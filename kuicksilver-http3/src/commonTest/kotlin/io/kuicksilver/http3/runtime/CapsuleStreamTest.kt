// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(io.kuicksilver.annotations.ExperimentalKuicksilverApi::class, kotlinx.coroutines.ExperimentalCoroutinesApi::class)

package io.kuicksilver.http3.runtime

import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.ClosedWriteChannelException
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.writeFully
import io.kuicksilver.http3.Capsule
import io.kuicksilver.http3.CapsuleConfig
import io.kuicksilver.http3.CapsuleProtocol
import io.kuicksilver.http3.CapsuleStream
import io.kuicksilver.http3.H3Pair
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3ErrorCode
import io.kuicksilver.http3.Http3Exception
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.Http3Stream
import io.kuicksilver.http3.QuicPair
import io.kuicksilver.http3.capsuleConfig
import io.kuicksilver.http3.contentHandedToTransport
import io.kuicksilver.http3.frame.SettingsId
import io.kuicksilver.http3.frame.VarInt
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.message.PseudoHeaders
import io.kuicksilver.http3.readAllBytes
import io.kuicksilver.http3.useScoped
import io.kuicksilver.http3.webtransport.readHeaders
import io.kuicksilver.http3.webtransport.resetCode
import io.kuicksilver.native.KslLoader
import io.kuicksilver.quic.DatagramSendResult
import io.kuicksilver.quic.DatagramUnsupportedReason
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicStream
import io.kuicksilver.quic.quicConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.take
import kotlinx.coroutines.flow.toList
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.Sink
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import io.kuicksilver.testkit.virtualTest as inVirtualTime

private const val WT_TYPE = 0x2843L

private val connectOn = http3Settings { enableConnectProtocol = true }

private val noH3Datagrams =
    http3Settings {
        enableConnectProtocol = true
        h3Datagram = false
    }

private val known = CapsuleConfig(knownTypes = setOf(WT_TYPE))

private fun capsuleBytes(
    type: Long,
    value: ByteArray,
) = VarInt.encode(type) + VarInt.encode(value.size.toLong()) + value

/** The HTTP/3 error code of a stream the peer reset or stopped, however the layer above reported it. */
private fun h3Code(e: Throwable): Long? =
    generateSequence(e) { it.cause }.firstNotNullOfOrNull {
        when (it) {
            is Http3Exception.Protocol -> it.h3Code
            is QuicException.StreamError.Reset -> it.code
            is QuicException.StreamError.Stopped -> it.code
            else -> null
        }
    }

/** Reads [s]'s input until the peer's reset and returns its code; fails when the input ends cleanly. */
private suspend fun peerResetCode(s: Http3Stream): Long? {
    val e =
        assertFailsWith<Throwable>("the stream ended cleanly instead of being reset") { withTimeout(5.seconds) { s.input.readAllBytes() } }
    return h3Code(e)
}

class CapsuleStreamTest {
    @BeforeTest fun load() = KslLoader.ensureLoaded()

    @Test fun capsulesBothWays() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val server =
                    async {
                        val s =
                            p.server
                                .acceptRequest()
                                .acceptConnect()
                                .useCapsuleProtocol(known)
                        val got = s.capsules.first()
                        s.send(Capsule(WT_TYPE, "ack".encodeToByteArray()))
                        s.close()
                        got
                    }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(known)
                c.send(Capsule(WT_TYPE, "bye".encodeToByteArray()))
                assertEquals(Capsule(WT_TYPE, "bye".encodeToByteArray()), withTimeout(5.seconds) { server.await() })
                // the server's close() wrote its queue, then FIN: the client's flow ends normally after the capsule
                assertEquals(listOf(Capsule(WT_TYPE, "ack".encodeToByteArray())), withTimeout(5.seconds) { c.capsules.toList() })
                c.close()
            }
        }

    /** RFC 9297 section 3.2: a capsule of an unknown type is skipped, whatever its size, and the next one is delivered. */
    @Test fun unknownCapsuleSkipped() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val server =
                    async {
                        p.server
                            .acceptRequest()
                            .acceptConnect()
                            .useCapsuleProtocol(known)
                    }
                val c = p.client.connect(connectReq(), "test-capsules")
                launch {
                    c.output.writeFully(capsuleBytes(0x2a, ByteArray(1 shl 20)))
                    c.output.writeFully(capsuleBytes(WT_TYPE, "x".encodeToByteArray()))
                    c.output.flushAndClose()
                }
                val s = withTimeout(5.seconds) { server.await() }
                assertEquals(listOf(Capsule(WT_TYPE, "x".encodeToByteArray())), withTimeout(10.seconds) { s.capsules.toList() })
            }
        }

    /** RFC 9297 section 3.3: a FIN inside a capsule is a malformed message, not a clean end; the stream is reset with H3_MESSAGE_ERROR. */
    @Test fun negative_truncatedCapsuleResetsStream() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val server =
                    async {
                        p.server
                            .acceptRequest()
                            .acceptConnect()
                            .useCapsuleProtocol(known)
                    }
                val c = p.client.connect(connectReq(), "test-capsules")
                c.output.writeFully(capsuleBytes(WT_TYPE, ByteArray(10)).copyOf(7))
                c.output.flushAndClose()
                val s = withTimeout(5.seconds) { server.await() }
                val e = assertFailsWith<Http3Exception.MessageError> { withTimeout(5.seconds) { s.capsules.toList() } }
                assertEquals(c.streamId, e.streamId)
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, peerResetCode(c))
            }
        }

    @Test fun negative_knownCapsuleAboveLimit() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val server =
                    async {
                        p.server
                            .acceptRequest()
                            .acceptConnect()
                            .useCapsuleProtocol(known)
                    }
                val c = p.client.connect(connectReq(), "test-capsules")
                launch {
                    peerMayHaveClosed {
                        c.output.writeFully(capsuleBytes(WT_TYPE, ByteArray(65_537)))
                        c.output.flushAndClose()
                    }
                }
                val s = withTimeout(5.seconds) { server.await() }
                assertFailsWith<Http3Exception.MessageError> { withTimeout(5.seconds) { s.capsules.toList() } }
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, peerResetCode(c))
                assertFalse(p.server.closed.isCompleted, "a malformed capsule is a stream error, the connection lives on")
            }
        }

    /**
     * RFC 9297 section 3.3: a capsule error is handled as a malformed message, which RFC 9114 section 4.1.2 makes "a stream
     * error of type H3_MESSAGE_ERROR"; section 8 describes a stream error as terminating the stream abruptly (RFC 9000
     * section 2.4), so the reading side is aborted too: a peer still sending into the stream is stopped with
     * H3_MESSAGE_ERROR instead of filling a window nobody reads.
     */
    @Test fun negative_malformedCapsuleStopsThePeersSending() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val server =
                    async {
                        p.server
                            .acceptRequest()
                            .acceptConnect()
                            .useCapsuleProtocol(known)
                    }
                val c = p.client.connect(connectReq(), "test-capsules")
                c.output.writeFully(VarInt.encode(WT_TYPE) + VarInt.encode(65_537)) // a known capsule above the limit, no FIN
                c.output.flush()
                val s = withTimeout(5.seconds) { server.await() }
                assertFailsWith<Http3Exception.MessageError> { withTimeout(5.seconds) { s.capsules.toList() } }
                val chunk = ByteArray(16_384)
                val e =
                    assertFailsWith<Throwable>("the peer's sending was never stopped") {
                        withTimeout(10.seconds) {
                            while (true) {
                                c.output.writeFully(chunk)
                                c.output.flush()
                            }
                        }
                    }
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, h3Code(e), "stopped with H3_MESSAGE_ERROR: $e")
            }
        }

    /** RFC 9297 section 3.5: without QUIC DATAGRAM (the peer's SETTINGS_H3_DATAGRAM=0) a datagram goes out as a DATAGRAM capsule. */
    @Test fun datagramCapsuleFallback() =
        h3Test {
            H3Pair.open(serverSettings = noH3Datagrams).useScoped { p ->
                val server =
                    async {
                        p.server
                            .acceptRequest()
                            .acceptConnect()
                            .useCapsuleProtocol()
                    }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol()
                assertEquals(DatagramSendResult.Sent, c.trySendDatagram("x".encodeToByteArray()))
                c.sendDatagram("y".encodeToByteArray())
                val s = withTimeout(5.seconds) { server.await() }
                assertEquals(
                    listOf("x", "y"),
                    withTimeout(5.seconds) {
                        s.datagrams
                            .take(2)
                            .toList()
                            .map { it.decodeToString() }
                    },
                )
                // the server's own SETTINGS_H3_DATAGRAM=0 (Disabled) falls back too
                assertEquals(DatagramSendResult.Sent, s.trySendDatagram("z".encodeToByteArray()))
                assertEquals("z", withTimeout(5.seconds) { c.datagrams.first() }.decodeToString())
            }
        }

    @Test fun datagramFallbackOff() =
        h3Test {
            H3Pair.open(serverSettings = noH3Datagrams).useScoped { p ->
                launch { p.server.acceptRequest().acceptConnect() }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(CapsuleConfig(datagramFallback = false))
                assertEquals(
                    DatagramSendResult.Unsupported(DatagramUnsupportedReason.PeerDoesNotSupport),
                    c.trySendDatagram("x".encodeToByteArray()),
                )
                assertFailsWith<QuicException.DatagramUnsupported> { c.sendDatagram("x".encodeToByteArray()) }
            }
        }

    /** RFC 9297 section 3.5: DATAGRAM capsules are received even when QUIC DATAGRAM frames are in use, in the same flow. */
    @Test fun datagramCapsuleReceivedWithQuicDatagrams() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val clientReady = CompletableDeferred<Unit>()
                launch {
                    val s = p.server.acceptRequest().acceptConnect()
                    clientReady.await()
                    s.output.writeFully(capsuleBytes(CapsuleProtocol.DATAGRAM, "cap".encodeToByteArray()))
                    s.output.flush()
                    assertEquals(DatagramSendResult.Sent, s.trySendDatagram("quic".encodeToByteArray()))
                }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol()
                val got =
                    async {
                        c.datagrams
                            .take(2)
                            .toList()
                            .map { it.decodeToString() }
                    }
                clientReady.complete(Unit)
                assertEquals(listOf("cap", "quic"), withTimeout(5.seconds) { got.await() }.sorted())
            }
        }

    /** RFC 9297 section 3.5: a datagram too large for QUIC is not turned into a capsule. */
    @Test fun tooLargeDoesNotFallBack() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch { p.server.acceptRequest().acceptConnect() }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol()
                assertIs<DatagramSendResult.TooLarge>(c.trySendDatagram(ByteArray(100_000)))
            }
        }

    /** RFC 9297 section 3.2: a CONNECT with content-length cannot use the Capsule Protocol; the receiver treats it as malformed. */
    @Test fun negative_capsuleProtocolWithContentLength() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val server =
                    async {
                        val s = p.server.acceptRequest().acceptConnect()
                        assertFailsWith<Http3Exception.MessageError> { s.useCapsuleProtocol() }
                    }
                // the server's reset races the 2xx: connect() either fails with it or returns a stream that sees it
                val connected =
                    runCatching {
                        p.client.connect(
                            http3Request("CONNECT", "server.test", "/chat") { headers = Http3Headers.of("content-length" to "0") },
                            "test-capsules",
                        )
                    }
                withTimeout(5.seconds) { server.await() }
                val code = connected.fold(onSuccess = { peerResetCode(it) }, onFailure = { h3Code(it) })
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, code, "client saw ${connected.exceptionOrNull() ?: "a stream"}")
            }
        }

    /** RFC 9297 section 3.2: a 204, 205 or 206 response cannot use the Capsule Protocol. */
    @Test fun negative_capsuleProtocolWith204() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val serverBody =
                    async {
                        val r = p.server.acceptRequest()
                        r.respond(204)
                        runCatching { withTimeout(5.seconds) { r.body.readAllBytes() } }.exceptionOrNull()
                    }
                val c = p.client.connect(connectReq(), "test-capsules")
                val e = assertFailsWith<Http3Exception.MessageError> { c.useCapsuleProtocol() }
                assertEquals(c.streamId, e.streamId)
                val seen = withTimeout(5.seconds) { serverBody.await() }
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, seen?.let(::h3Code), "the server saw $seen")
            }
        }

    /** Our own message breaking section 3.2 is a programming error, reported before any capsule is sent. */
    @Test fun ownContentTypeRejected() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch { p.server.acceptRequest().acceptConnect() }
                val c =
                    p.client.connect(
                        http3Request("CONNECT", "server.test", "/chat") { headers = Http3Headers.of("content-type" to "text/plain") },
                        "test-capsules",
                    )
                assertFailsWith<IllegalStateException> { c.useCapsuleProtocol() }
            }
        }

    @Test fun capsuleProtocolFieldParsing() {
        fun enabled(vararg values: String) = CapsuleProtocol.isEnabled(Http3Headers(values.map { "capsule-protocol" to it }))
        assertTrue(enabled("?1"))
        assertTrue(enabled("?1;a=b"))
        assertTrue(enabled(" ?1 "))
        assertTrue(enabled("?1;a;b=?0;c=\"s;t\";d=12.5"))
        assertFalse(enabled("?0"))
        assertFalse(enabled("1"))
        assertFalse(enabled("\"?1\""))
        assertFalse(enabled("?1", "?1"))
        assertFalse(enabled("?1, ?1"))
        assertFalse(enabled("?1;"))
        assertFalse(enabled("?1;A=b"))
        assertFalse(enabled("?1x"))
        assertFalse(enabled(""))
        assertFalse(CapsuleProtocol.isEnabled(Http3Headers.Empty))
        assertTrue(CapsuleProtocol.isEnabled(Http3Headers.of(CapsuleProtocol.Enabled)))
        assertEquals("capsule-protocol" to "?1", CapsuleProtocol.Enabled)
    }

    @Test fun useTwiceFails() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch { p.server.acceptRequest().acceptConnect() }
                val c = p.client.connect(connectReq(), "test-capsules")
                c.useCapsuleProtocol()
                assertFailsWith<IllegalStateException> { c.useCapsuleProtocol() }
            }
        }

    @Test fun sendAfterCloseFails() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch { p.server.acceptRequest().acceptConnect() }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(known)
                c.close()
                c.close() // again: nothing more
                assertFailsWith<IllegalStateException> { c.send(Capsule(WT_TYPE, ByteArray(0))) }
                assertEquals(DatagramSendResult.Closed, c.trySendDatagram(byteArrayOf(1)))
            }
        }

    /** Asking the peer to stop sending ends the capsule flow with an error, so a collector never waits for capsules that will not come. */
    @Test fun stopSendingEndsCapsules() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch { p.server.acceptRequest().acceptConnect() }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(known)
                val collected = async { runCatching { c.capsules.toList() } }
                c.stream.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                assertTrue(withTimeout(5.seconds) { collected.await() }.isFailure)
            }
        }

    /** A connection that closes under a capsule stream fails the flow: a protocol on top must not read it as an orderly end. */
    @Test fun connectionCloseFailsCapsules() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch {
                    // The client closes right after its CONNECT is answered; the server's side of that exchange can
                    // still be in flight and see the client's H3_NO_ERROR close (seen on the API 24 emulator).
                    try {
                        p.server.acceptRequest().acceptConnect()
                    } catch (e: Http3Exception.Protocol) {
                        if (e.h3Code != Http3ErrorCode.NO_ERROR || e.initiator != Initiator.Peer) throw e
                    }
                }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(known)
                val collected = async { runCatching { c.capsules.toList() } }
                p.client.close()
                assertTrue(withTimeout(5.seconds) { collected.await() }.isFailure)
            }
        }

    /**
     * A terminal capsule (WebTransport's WT_CLOSE_SESSION, draft-ietf-webtrans-http3 section 6) is delivered; a capsule
     * after it, even of an unknown type, resets the stream with H3_MESSAGE_ERROR and fails the flow.
     */
    @Test fun negative_capsuleAfterTerminalCapsule() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val terminal = CapsuleConfig(knownTypes = setOf(WT_TYPE), terminalTypes = setOf(WT_TYPE))
                val server =
                    async {
                        p.server
                            .acceptRequest()
                            .acceptConnect()
                            .useCapsuleProtocol(terminal)
                    }
                val c = p.client.connect(connectReq(), "test-capsules")
                launch {
                    peerMayHaveClosed {
                        c.output.writeFully(capsuleBytes(WT_TYPE, "close".encodeToByteArray()) + capsuleBytes(0x2a, ByteArray(4)))
                        c.output.flush()
                    }
                }
                val s = withTimeout(5.seconds) { server.await() }
                val got = ArrayList<Capsule>()
                assertFailsWith<Http3Exception.MessageError> { withTimeout(5.seconds) { s.capsules.collect { got += it } } }
                assertEquals(listOf(Capsule(WT_TYPE, "close".encodeToByteArray())), got)
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, peerResetCode(c))
            }
        }

    /** A terminal capsule followed by the FIN is a clean end. */
    @Test fun terminalCapsuleThenFinEndsCleanly() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val terminal =
                    capsuleConfig {
                        knownTypes = setOf(WT_TYPE)
                        terminalTypes = setOf(WT_TYPE)
                    }
                val server =
                    async {
                        p.server
                            .acceptRequest()
                            .acceptConnect()
                            .useCapsuleProtocol(terminal)
                    }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(terminal)
                c.send(Capsule(WT_TYPE, "close".encodeToByteArray()))
                c.close()
                val s = withTimeout(5.seconds) { server.await() }
                assertEquals(listOf(Capsule(WT_TYPE, "close".encodeToByteArray())), withTimeout(5.seconds) { s.capsules.toList() })
            }
        }

    /**
     * What a peer that reads nothing lets `send` accept is bounded, and resetting the stream ends a writer it holds:
     * the pending sends fail and close() fails instead of waiting.
     *
     * The bound is the sum of fixed limits: the capsule queue (32 x 60 KB), one more batch of it that the writer took, the
     * HTTP/3 writer's channel (about 2 MiB of ktor buffering), and on the peer its stream window (512 KiB, at most
     * `maxStreamWindow` = 6 MiB once tuned) plus what its HTTP/3 layer holds unread (144 KiB): under 12.5 MB. The transport
     * takes no byte beyond that window (`QuicConfig.maxSendBuffer` is larger). The sender offers 30 MB. In virtual time: it
     * is looked at once everything below it stands still, so each of those buffers took all it takes, and a buffer without a
     * limit would have taken the rest.
     */
    @Test fun negative_capsuleSendsBoundedWhenPeerReadsNothing() =
        virtualTest {
            val p = h3Pair(serverSettings = connectOn)
            scope.async { p.server.acceptRequest().acceptConnect() } // never reads
            val c = now { p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(known) }
            val size = 60_000 + 4L // value plus the type and length varints
            val offered = 500 * size // 30 MB
            val bound = 12_500_000L
            var accepted = 0L
            val sender =
                scope.async {
                    runCatching {
                        repeat(500) {
                            c.send(Capsule(WT_TYPE, ByteArray(60_000)))
                            accepted += size
                        }
                    }
                }
            pass(10.seconds)
            assertTrue(sender.isActive, "the sender ended with $accepted of $offered bytes accepted though the peer read nothing")
            val stalled = accepted
            pass(20.seconds)
            assertEquals(stalled, accepted, "nothing below the sender moves any more")
            assertTrue(stalled > known.sendQueue * size, "more than the capsule queue is full: $stalled bytes accepted")
            assertTrue(stalled <= bound, "$stalled bytes accepted, above the bound of $bound")
            assertTrue(sender.isActive, "the sender still waits")
            c.stream.reset(Http3ErrorCode.REQUEST_CANCELLED)
            pass(1.seconds)
            assertTrue(sender.isCompleted, "a send stayed suspended after the stream was reset")
            assertTrue(sender.getCompleted().isFailure, "the sender finished all $offered bytes though the peer read nothing")
            assertTrue(accepted <= bound, "$accepted bytes accepted once the stream was reset, above the bound of $bound")
            assertFails("close() succeeded after the reset") { now { c.close() } }
        }

    /** A capsule stream the server accepted from a raw client that has read the 200 and gives [window] bytes of credit. */
    private suspend fun withRawClient(
        window: Long = 4096,
        block: suspend CoroutineScope.(QuicPair, QuicStream, CapsuleStream) -> Unit,
    ) {
        QuicPair.open().useScoped { q ->
            val credit =
                quicConfig {
                    flowControl {
                        initialStreamWindow = window
                        maxStreamWindow = window
                    }
                }
            val (c, s) = q.connect(credit)
            val server = Http3Connection.server(s, connectOn)
            val raw = RawPeer(c)
            raw.openControl()
            val accepted =
                async {
                    server
                        .acceptRequest()
                        .acceptConnect()
                        .useCapsuleProtocol(known)
                }
            val st = c.openBidi()
            val head =
                listOf(
                    ":method" to "CONNECT",
                    ":protocol" to "test-capsules",
                    ":scheme" to "https",
                    ":authority" to "server.test",
                    ":path" to "/",
                )
            st.output.writeFully(raw.headers(st.id, head))
            st.output.flush()
            assertEquals("200", readHeaders(st)[":status"])
            block(q, st, withTimeout(5.seconds) { accepted.await() })
        }
    }

    /**
     * close() returns once the FIN has left behind the capsules, not once a buffer took them: until the peer gives credit for a
     * capsule longer than its window, close() waits, and the caller's bound and reset end the stream.
     */
    @Test fun negative_closeWaitsForTheFinToLeave() =
        inVirtualTime {
            withRawClient { _, st, s ->
                s.send(Capsule(WT_TYPE, ByteArray(5000)))
                assertNull(withTimeoutOrNull(10.seconds) { s.close() }, "close() returned with its capsule unsent")
                val closing = async(start = CoroutineStart.UNDISPATCHED) { runCatching { s.close() } }
                s.stream.reset(Http3ErrorCode.CONNECT_ERROR)
                assertTrue(withTimeout(5.seconds) { closing.await() }.isFailure, "the capsule was not written")
                assertEquals(Http3ErrorCode.CONNECT_ERROR, resetCode(st))
                assertFails("close() succeeded after the reset") { withTimeout(5.seconds) { s.close() } }
            }
        }

    /**
     * The peer stops the stream while the transport still holds capsules it took, and before the FIN followed them: the stop
     * meets only the FIN, but the capsules did not leave, so close() fails with the peer's code.
     */
    @Test fun negative_closeFailsWhenTheStopMeetsCapsulesTheTransportStillHolds() =
        h3Test {
            withRawClient(window = 1L shl 20) { q, st, s ->
                val size = 300_000
                // nothing arrives, so nothing is acknowledged: the congestion window lets out only the start of the capsule
                q.net.drop = { from, _, _ -> from == q.server.localAddress }
                s.send(Capsule(WT_TYPE, ByteArray(size)))
                awaitCondition("the capsule handed to the transport") { (s.stream.contentHandedToTransport ?: 0) > size }
                st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                awaitOutputStopped((s.stream as Http3StreamImpl).quicStream)
                repeat(2) {
                    val e = assertFails("close() returned though the capsule did not leave") { withTimeout(5.seconds) { s.close() } }
                    assertEquals(Http3ErrorCode.REQUEST_CANCELLED, h3Code(e), "$e")
                }
            }
        }

    /** The peer reads, or stops the stream, or its connection goes: a close() that waits ends with each. */
    @Test fun aWaitingCloseEndsWithTheStream() =
        h3Test {
            withRawClient { _, st, s ->
                s.send(Capsule(WT_TYPE, ByteArray(5000)))
                val closing = async(start = CoroutineStart.UNDISPATCHED) { s.close() }
                assertTrue(withTimeout(5.seconds) { st.input.readAllBytes() }.size > 5000)
                withTimeout(5.seconds) { closing.await() }
                s.close() // the FIN has left: whatever follows changes nothing
                st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                s.close()
            }
            withRawClient { _, st, s ->
                s.send(Capsule(WT_TYPE, ByteArray(5000)))
                val closing = async(start = CoroutineStart.UNDISPATCHED) { runCatching { s.close() } }
                st.stopSending(Http3ErrorCode.REQUEST_CANCELLED)
                assertEquals(Http3ErrorCode.REQUEST_CANCELLED, h3Code(withTimeout(5.seconds) { closing.await() }.exceptionOrNull()!!))
            }
            withRawClient { q, _, s ->
                s.send(Capsule(WT_TYPE, ByteArray(5000)))
                val closing = async(start = CoroutineStart.UNDISPATCHED) { runCatching { s.close() } }
                q.close()
                assertTrue(withTimeout(5.seconds) { closing.await() }.isFailure)
            }
        }

    /**
     * `close()` reports a queue that could not be written also when the peer stopped the stream while nothing was being
     * written: its STOP_SENDING meets the stream only at the next write, after the capsule left the queue.
     */
    @Test fun negative_closeFailsWhenAQueuedCapsuleCouldNotBeWritten() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch {
                    p.server
                        .acceptRequest()
                        .acceptConnect()
                        .stopSending(Http3ErrorCode.CONNECT_ERROR)
                }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(known)
                awaitOutputStopped((c.stream as Http3StreamImpl).quicStream)
                val e =
                    assertFailsWith<Throwable>("close() returned though the capsule was not written") {
                        withTimeout(5.seconds) {
                            c.send(Capsule(WT_TYPE, ByteArray(1)))
                            c.close()
                        }
                    }
                assertEquals(Http3ErrorCode.CONNECT_ERROR, h3Code(e), "$e")
                // asked again, the same answer
                assertEquals(Http3ErrorCode.CONNECT_ERROR, h3Code(assertFailsWith<Throwable> { withTimeout(5.seconds) { c.close() } }))
            }
        }

    /** The other order: the capsule went out before the stop, so nothing of the queue was lost and `close()` succeeds. */
    @Test fun closeSucceedsWhenTheStopCameAfterTheLastCapsule() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                launch {
                    val s =
                        p.server
                            .acceptRequest()
                            .acceptConnect()
                            .useCapsuleProtocol(known)
                    s.capsules.first()
                    s.stream.stopSending(Http3ErrorCode.CONNECT_ERROR)
                }
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(known)
                c.send(Capsule(WT_TYPE, ByteArray(1)))
                awaitOutputStopped((c.stream as Http3StreamImpl).quicStream)
                withTimeout(5.seconds) { c.close() }
            }
        }

    /**
     * A capsule stream whose QUIC stream ends with the peer's stop right after it took [writes] writes: a DATA frame is
     * two of them, its header and its content. Gives what `close()` made of [capsules].
     */
    private suspend fun closedWhenStoppedAfter(
        p: H3Pair,
        writes: Int,
        vararg capsules: Capsule,
        torn: Boolean = false,
    ): Result<Unit> {
        val session = p.client.session
        val real = session.quic.openBidi()
        // a request of its own for the server: content first would be its connection error
        session.writeHeadersFrame(real, PseudoHeaders.buildRequest(http3Request("POST", "server.test", "/capsules")))
        val stopped = QuicException.StreamError.Stopped(real.id, Http3ErrorCode.CONNECT_ERROR, Initiator.Peer)
        val st =
            object : QuicStream by real {
                override val output = StoppedAfter(writes, real.output, stopped, torn)
            }
        val none = Http3Headers.of()
        val writer = ResponseWriterImpl(session, st, request = null, tunnel = true)
        val stream =
            Http3StreamImpl(session, st, ByteChannel(), writer, DatagramInbox.closed(), none, 200, none, isClient = true)
        val c = stream.useCapsuleProtocol(known)
        return runCatching {
            withTimeout(5.seconds) {
                capsules.forEachIndexed { i, capsule ->
                    val before = writer.handedToTransport
                    c.send(capsule)
                    // a frame of its own for each capsule
                    if (i < capsules.lastIndex) awaitCondition("the capsule written") { writer.handedToTransport > before }
                }
                c.close()
            }
        }
    }

    /**
     * [closeSucceedsWhenTheStopCameAfterTheLastCapsule] with the stop at the earliest moment after the capsule: the QUIC
     * stream took its last byte, and whatever the writer asks of the stream next fails.
     */
    @Test fun closeSucceedsWhenTheStopFollowsTheLastByteAtOnce() =
        inVirtualTime {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val capsule = Capsule(WT_TYPE, ByteArray(5))
                closedWhenStoppedAfter(p, writes = 1, capsule).getOrThrow()
                closedWhenStoppedAfter(p, writes = 2, capsule, capsule).getOrThrow()
            }
        }

    /** A stop in the middle of a frame, or between two, leaves capsules unwritten: `close()` fails with the peer's code. */
    @Test fun negative_closeFailsWhenTheStopCameInTheMiddleOfAPiece() =
        inVirtualTime {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val capsule = Capsule(WT_TYPE, ByteArray(5))
                for ((writes, count, torn) in listOf(Triple(0, 1, false), Triple(1, 1, true), Triple(1, 2, false), Triple(2, 2, true))) {
                    val e = closedWhenStoppedAfter(p, writes, *Array(count) { capsule }, torn = torn).exceptionOrNull()
                    assertEquals(
                        Http3ErrorCode.CONNECT_ERROR,
                        e?.let(::h3Code),
                        "stopped after $writes writes of $count capsules, the last one cut: $torn: $e",
                    )
                }
            }
        }

    /**
     * The output of a stream the peer stops, with [cause], right after [left] writes (a frame each) went to [inner]; [torn]: in the middle
     * of the last of them, which fails.
     */
    @OptIn(InternalAPI::class)
    private class StoppedAfter(
        private var left: Int,
        private val inner: ByteWriteChannel,
        private val cause: Throwable,
        private val torn: Boolean,
    ) : ByteWriteChannel by inner {
        private var written = false
        override val autoFlush get() = true
        override val closedCause: Throwable? get() = cause.takeIf { left == 0 }
        override val isClosedForWrite: Boolean get() = left == 0
        override val writeBuffer: Sink
            get() {
                failIfStopped()
                written = true
                return inner.writeBuffer
            }

        private fun failIfStopped() {
            if (left == 0) throw ClosedWriteChannelException(cause)
        }

        override suspend fun flush() {
            failIfStopped()
            inner.flush()
            if (written) left--
            if (written && torn) failIfStopped()
            written = false
        }

        override suspend fun flushAndClose() {
            failIfStopped()
            inner.flushAndClose()
        }
    }

    /** A connection lost with the queue unwritten: `close()` ends with the connection's error, it does not wait. */
    @Test fun negative_closeFailsWhenTheConnectionIsLostWithTheQueueUnwritten() =
        inVirtualTime {
            val little = quicConfig { flowControl { maxSendBuffer = 64 * 1024 } }
            H3Pair.open(serverSettings = connectOn, clientQuic = little).useScoped { p ->
                launch { p.server.acceptRequest().acceptConnect() } // reads nothing
                val c = p.client.connect(connectReq(), "test-capsules").useCapsuleProtocol(known)
                // above what the peer's stream window and our send buffer take, so the last of it waits for credit
                repeat(15) { c.send(Capsule(WT_TYPE, ByteArray(60_000))) }
                val closing = async(start = CoroutineStart.UNDISPATCHED) { runCatching { c.close() } }
                assertTrue(closing.isActive, "close() returned with the queue unwritten")
                p.client.close()
                val e = withTimeout(5.seconds) { closing.await() }.exceptionOrNull()
                assertTrue(e != null && e !is CancellationException, "close() ended with $e though the capsules were not written")
            }
        }

    /**
     * RFC 9297 section 3.2: "The Capsule Protocol only applies to definitions of new HTTP upgrade tokens"; RFC 9220's
     * `websocket` defines no capsules and no datagram semantics (section 2), so neither side speaks it on a WebSocket
     * stream, and no DATAGRAM capsule goes into the WebSocket's bytes even with HTTP/3 datagrams off. Before, both sides
     * took the Capsule Protocol and the client sent a DATAGRAM capsule there.
     */
    @Test fun negative_noCapsuleProtocolOnAWebSocketStream() =
        h3Test {
            H3Pair.open(serverSettings = noH3Datagrams).useScoped { p ->
                val server = async { p.server.acceptRequest().acceptConnect() }
                val c = p.client.connect(connectReq(), "websocket")
                assertFailsWith<IllegalStateException> { c.useCapsuleProtocol() }
                val s = withTimeout(5.seconds) { server.await() }
                assertFailsWith<IllegalStateException> { s.useCapsuleProtocol() }
                // the streams are left as they were: their bytes still flow
                c.output.writeFully("frame".encodeToByteArray())
                c.output.flushAndClose()
                assertEquals("frame", withTimeout(5.seconds) { s.input.readAllBytes() }.decodeToString())
                s.output.flushAndClose()
            }
        }

    /** A classic CONNECT carries no upgrade token at all (RFC 9110 section 9.3.6): the server cannot speak capsules on it either. */
    @Test fun negative_noCapsuleProtocolOnAClassicConnect() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val server = async { p.server.acceptRequest().acceptConnect() }
                val body = ByteChannel()
                val r = p.client.request(http3Request("CONNECT", "server.test:443", null) { this.body = body })
                assertEquals(200, r.status)
                val s = withTimeout(5.seconds) { server.await() }
                assertFailsWith<IllegalStateException> { s.useCapsuleProtocol() }
                body.flushAndClose()
                s.output.flushAndClose()
                withTimeout(5.seconds) { r.body.readAllBytes() }
            }
        }

    /**
     * RFC 9297 section 3.4: "The Capsule-Protocol header field MUST NOT be used on HTTP responses with a status code that
     * is both different from 101 (Switching Protocols) and outside the 2xx (Successful) range", and section 3.2: a
     * message using the Capsule Protocol carries no content-type and is no 204. Our server refuses such a response head
     * with IllegalArgumentException, as any other invalid response field; before, it went out.
     */
    @Test fun negative_capsuleProtocolFieldRefusedOnOwnResponses() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val refused =
                    listOf<suspend (Http3ServerRequest) -> Unit>(
                        { it.sendInformational(103, Http3Headers.of(CapsuleProtocol.Enabled)) },
                        { it.respond(404, Http3Headers.of(CapsuleProtocol.Enabled)) },
                        { it.respond(200, Http3Headers.of(CapsuleProtocol.Enabled, "content-type" to "text/plain")) },
                        { it.respond(204, Http3Headers.of(CapsuleProtocol.Enabled)) },
                    )
                for ((i, answer) in refused.withIndex()) {
                    val client = launch { runCatching { p.client.connect(connectReq(), "test-capsules") } }
                    val r = withTimeout(5.seconds) { p.server.acceptRequest() }
                    assertFailsWith<IllegalArgumentException>("answer $i") { answer(r) }
                    runCatching { r.reset(Http3ErrorCode.REQUEST_CANCELLED) }
                    withTimeout(5.seconds) { client.join() }
                }
                // a 2xx that enables it is what section 3.4 allows
                launch { p.server.acceptRequest().acceptConnect(Http3Headers.of(CapsuleProtocol.Enabled)) }
                val c = p.client.connect(connectReq(), "test-capsules")
                assertTrue(CapsuleProtocol.isEnabled(c.headers))
                c.useCapsuleProtocol().close()
            }
        }

    /**
     * RFC 9297 section 3.2: a request that enables the Capsule Protocol (`Capsule-Protocol: ?1`) and carries content-type
     * is malformed ("A receiver that observes a violation of these requirements MUST treat the HTTP message as
     * malformed"). acceptConnect finds it before any 2xx: the client gets a 400 and STOP_SENDING H3_MESSAGE_ERROR (RFC 9114
     * section 4.1.2), never a tunnel. Before, the 200 went out and the check waited for useCapsuleProtocol.
     */
    @Test fun negative_capsuleRequestBreakingSection32IsRefusedBeforeAny200() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val server = Http3Connection.server(s, connectOn)
                val raw = RawPeer(c)
                raw.openControl()
                val st = c.openBidi()
                val req =
                    listOf(
                        ":method" to "CONNECT",
                        ":protocol" to "test-capsules",
                        ":scheme" to "https",
                        ":authority" to "server.test",
                        ":path" to "/chat",
                        "capsule-protocol" to "?1",
                        "content-type" to "text/plain",
                    )
                st.output.writeFully(raw.headers(st.id, req))
                st.output.flush()
                val r = withTimeout(5.seconds) { server.acceptRequest() }
                assertFailsWith<Http3Exception.MessageError> { r.acceptConnect() }
                assertEquals("400", readHeaders(st)[":status"])
                peerStopped(Http3ErrorCode.MESSAGE_ERROR) {
                    awaitOutputStopped(st)
                    st.output.writeFully(raw.data("x".encodeToByteArray()))
                    st.output.flush()
                }
            }
        }

    /** The client side: a request enabling the Capsule Protocol with content-type is refused before a stream is opened. */
    @Test fun negative_ownCapsuleRequestBreakingSection32IsRefused() =
        h3Test {
            H3Pair.open(serverSettings = connectOn).useScoped { p ->
                val req =
                    http3Request("CONNECT", "server.test", "/chat") {
                        headers = Http3Headers.of(CapsuleProtocol.Enabled, "content-type" to "text/plain")
                    }
                assertFailsWith<IllegalArgumentException> { withTimeout(5.seconds) { p.client.connect(req, "test-capsules") } }
            }
        }

    /**
     * A 2xx that enables the Capsule Protocol and carries content-type is a malformed response (RFC 9297 section 3.2):
     * connect() fails with [Http3Exception.MessageError] and aborts the stream with H3_MESSAGE_ERROR (RFC 9114 section
     * 4.1.2), instead of handing out a tunnel whose check waits for useCapsuleProtocol.
     */
    @Test fun negative_capsuleResponseBreakingSection32FailsTheConnect() =
        h3Test {
            QuicPair.open().useScoped { q ->
                val (c, s) = q.connect()
                val client = Http3Connection.client(c)
                val raw = RawPeer(s)
                raw.openControl(listOf(SettingsId.ENABLE_CONNECT_PROTOCOL to 1L))
                val connect = async { runCatching { client.connect(connectReq(), "test-capsules") } }
                val st = withTimeout(5.seconds) { s.acceptBidi() }
                val head = listOf(":status" to "200", "capsule-protocol" to "?1", "content-type" to "text/plain")
                // the client aborts the stream on these HEADERS at once, reset and STOP_SENDING both H3_MESSAGE_ERROR, and on a
                // slow host the stop lands before this flush returns (the write itself sends; the channel auto-flushes): that
                // order is the one tested, and only that stop is tolerated
                peerStopped(Http3ErrorCode.MESSAGE_ERROR) {
                    st.output.writeFully(raw.headers(st.id, head))
                    awaitOutputStopped(st)
                    st.output.flush()
                }
                assertIs<Http3Exception.MessageError>(withTimeout(5.seconds) { connect.await() }.exceptionOrNull())
                assertEquals(Http3ErrorCode.MESSAGE_ERROR, resetCode(st))
            }
        }

    @Test fun capsuleEqualityAndConfigRanges() {
        assertEquals(Capsule(1, byteArrayOf(1, 2)), Capsule(1, byteArrayOf(1, 2)))
        assertEquals(Capsule(1, byteArrayOf(1, 2)).hashCode(), Capsule(1, byteArrayOf(1, 2)).hashCode())
        assertNotEquals(Capsule(1, byteArrayOf(1, 2)), Capsule(2, byteArrayOf(1, 2)))
        assertNotEquals(Capsule(1, byteArrayOf(1, 2)), Capsule(1, byteArrayOf(1, 3)))
        assertFailsWith<IllegalArgumentException> { Capsule(-1, ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { Capsule(1L shl 62, ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { CapsuleConfig(maxCapsuleLength = 0) }
        assertFailsWith<IllegalArgumentException> { CapsuleConfig(maxCapsuleLength = 1_048_577) }
        assertFailsWith<IllegalArgumentException> { CapsuleConfig(knownTypes = setOf(1L shl 62)) }
        assertFailsWith<IllegalArgumentException> { CapsuleConfig(receiveQueue = 0) }
        assertFailsWith<IllegalArgumentException> { CapsuleConfig(terminalTypes = setOf(WT_TYPE)) } // not a known type
        assertFailsWith<IllegalArgumentException> { CapsuleConfig(knownTypes = setOf(0), terminalTypes = setOf(0)) }
        val c =
            capsuleConfig {
                knownTypes = setOf(WT_TYPE)
                datagramFallback = false
            }
        assertEquals(setOf(WT_TYPE), c.knownTypes)
        assertFalse(c.datagramFallback)
        assertEquals(c.maxCapsuleLength, c.toBuilder().build().maxCapsuleLength)
    }
}
