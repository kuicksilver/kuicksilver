// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.ClientHelloInfo
import io.kuicksilver.tls.QuicSessionTicket
import io.kuicksilver.tls.QuicTlsDecisions

/** Lifecycle of a connection as the core reports it. */
public enum class ConnectionState {
    /** The TLS handshake is running (RFC 9001 section 4). */
    Handshaking,

    /** The handshake completed on our side; the client waits for HANDSHAKE_DONE to confirm it (RFC 9001 section 4.1.1). */
    Established,

    /** The handshake is confirmed (RFC 9001 section 4.1.2): key updates and migration are allowed. */
    Confirmed,

    /** We sent CONNECTION_CLOSE and answer further packets with it for 3 x PTO (RFC 9000 section 10.2.1). */
    Closing,

    /** The peer closed or reset the connection; we send nothing for 3 x PTO (RFC 9000 section 10.2.2). */
    Draining,

    /** The connection is over and its native resources are freed. */
    Closed,
}

/** What the core tells its runtime through [ConnectionCore.nextEvent]. */
public sealed interface ConnectionEvent {
    /**
     * The handshake completed (RFC 9001 section 4.1.1): [ConnectionCore.peerCertificates] and [ConnectionCore.negotiatedAlpn] are readable.
     * On a client whose trust has a key to remember it comes only after [TrustCommitRequested] was answered.
     */
    public object HandshakeCompleted : ConnectionEvent

    /**
     * The handshake paused for certificate verification: run `session.verifyPeer(chain)` off the loop and pass the result to
     * [ConnectionCore.resumeVerify]. A `TrustConfig.Tofu` first contact accepted here is not remembered yet: [TrustCommitRequested]
     * follows once the server proved that it holds the key.
     */
    public class VerifyRequested internal constructor(
        /** The peer's certificate chain as presented, leaf first. */
        public val chain: List<Certificate>,
        /** The TLS session that verifies [chain][ConnectionEvent.VerifyRequested.chain]. */
        public val session: QuicTlsDecisions,
    ) : ConnectionEvent

    /**
     * Client with `TrustConfig.Tofu`: the handshake with a server met for the first time completed, and its key has to be stored
     * before the connection counts as trusted. Run `session.commitTrust()` off the loop and pass what it threw, or null, to
     * [ConnectionCore.resumeTrustCommit]: [HandshakeCompleted] comes then. Until then [ConnectionCore.openStream] and
     * [ConnectionCore.writeStream] throw IllegalStateException; events of streams the server opened may come already, and can be read.
     * Left unanswered, the connection ends with a handshake timeout, so a server whose key was never stored cannot pass for one that was.
     */
    @ExperimentalKuicksilverApi
    public class TrustCommitRequested internal constructor(
        /** The TLS session that remembers the key. */
        public val session: QuicTlsDecisions,
    ) : ConnectionEvent

    /**
     * Server: the handshake paused at the ClientHello for the configuration's `sniSelector`: run
     * `session.selectSni(clientHello)` off the loop and pass the result to [ConnectionCore.resumeSni] (or close it when the
     * connection ended meanwhile).
     */
    public class SniRequested internal constructor(
        /** What the ClientHello asks for: server name, ALPN offer, signature schemes. */
        public val clientHello: ClientHelloInfo,
        /** The TLS session whose handshake is paused. */
        public val session: QuicTlsDecisions,
    ) : ConnectionEvent

    /** The peer opened stream [id][ConnectionEvent.StreamOpened.id] (RFC 9000 section 3.2); a lower stream of the same type it skipped gets its own event first. */
    public class StreamOpened internal constructor(
        /** The stream the peer opened. */
        public val id: Long,
    ) : ConnectionEvent

    /**
     * Stream [id][ConnectionEvent.StreamReadable.id] has new data, its end or its reset for [ConnectionCore.readStream], or
     * data arrived beyond a gap (its highest received offset grew, nothing new to read yet); raised again only after more
     * arrives.
     */
    public class StreamReadable internal constructor(
        /** The stream with something to read. */
        public val id: Long,
    ) : ConnectionEvent

    /**
     * Stream [id][ConnectionEvent.StreamWritable.id] can make progress again: acknowledgements freed send-buffer room after [ConnectionCore.writeStream] took fewer bytes
     * than offered, or the peer raised its flow-control credit (MAX_STREAM_DATA, MAX_DATA; RFC 9000 section 4.1) while the stream had
     * data waiting to be sent. Retry the write; the event is a hint, a write may still take fewer bytes when other streams share the
     * buffer. Also, for a stream whose [QuicStream.sendReleased] is followed, once acknowledgements or a reset released
     * some of its buffered bytes.
     */
    public class StreamWritable internal constructor(
        /** The stream that can be written to again. */
        public val id: Long,
    ) : ConnectionEvent

    /**
     * The peer abandoned stream [id][ConnectionEvent.StreamReset.id] with RESET_STREAM and application error [code][ConnectionEvent.StreamReset.code] (RFC 9000 section 19.4); its reads end with
     * -1. After RESET_STREAM_AT (draft-ietf-quic-reliable-stream-reset) it comes once the reliable bytes were read.
     */
    public class StreamReset internal constructor(
        /** The stream the peer reset. */
        public val id: Long,
        /** The application error code of the RESET_STREAM. */
        public val code: Long,
        /** RESET_STREAM_AT: the reliable bytes were read, and the reader may still hold some it has not handed over. */
        internal val afterData: Boolean = false,
    ) : ConnectionEvent

    /**
     * The peer sent STOP_SENDING with [code][ConnectionEvent.StopSendingReceived.code] for stream [id][ConnectionEvent.StopSendingReceived.id] (RFC 9000 section 19.5); the core already answered with RESET_STREAM carrying
     * the same code, or the code of our RESET_STREAM_AT when one went first (draft-ietf-quic-reliable-stream-reset section 5.2).
     * Raised before the [StreamFinalSize] that answer fixes for the sending half.
     */
    public class StopSendingReceived internal constructor(
        /** The stream the peer asked this endpoint to stop sending on. */
        public val id: Long,
        /** The application error code of the STOP_SENDING. */
        public val code: Long,
    ) : ConnectionEvent

    /**
     * Stream [id][ConnectionEvent.StreamFinished.id] is done in both directions — its sending half acknowledged, or reset with that RESET_STREAM acknowledged (RFC 9000 section 3.1), its receiving half read to the end or reset
     * and consumed — and was retired: its state is gone and, for a peer stream, its credit returns through MAX_STREAMS (for one
     * that ended with our reset, at that reset's acknowledgment, when this is raised). Raised once.
     */
    public class StreamFinished internal constructor(
        /** The stream that is done. */
        public val id: Long,
    ) : ConnectionEvent

    /**
     * The final size of one half of stream [id][ConnectionEvent.StreamFinalSize.id] is fixed (RFC 9000 section 4.5): for
     * [sending][ConnectionEvent.StreamFinalSize.sending], once the sending half's reset was queued (RESET_STREAM,
     * RESET_STREAM_AT, or the answer to the peer's STOP_SENDING) or its FIN first went out; for the receiving half, once the
     * peer's FIN, RESET_STREAM or RESET_STREAM_AT told it, whether or not the bytes were read.
     * [size][ConnectionEvent.StreamFinalSize.size] is the flow-control credit the stream consumed. Raised once per half; for
     * a client stream sent in 0-RTT only after the server accepted it (a rejection drops the stream instead).
     */
    @ExperimentalKuicksilverApi
    public class StreamFinalSize internal constructor(
        /** The stream whose final size is known. */
        public val id: Long,
        /** True for our sending half, false for the peer's (our receiving half). */
        public val sending: Boolean,
        /** The final size in bytes. */
        public val size: Long,
    ) : ConnectionEvent

    /**
     * The peer raised its stream limit ([bidi][ConnectionEvent.StreamsAvailable.bidi] or unidirectional) with MAX_STREAMS (RFC 9000 section 4.6) after
     * [ConnectionCore.openStream] was refused at the old one: retry the open. Raised once per refusal.
     */
    public class StreamsAvailable internal constructor(
        /** True for bidirectional streams, false for unidirectional ones. */
        public val bidi: Boolean,
    ) : ConnectionEvent

    /**
     * The connection ended for [reason][ConnectionEvent.Closed.reason]; raised once. A loop can stop reading events at it: only a
     * [StreamFinalSize] of a stream that the end, or a reset after it, settled may still follow.
     */
    public class Closed internal constructor(
        /** Why the connection ended. */
        public val reason: QuicException.ConnectionLost,
    ) : ConnectionEvent

    /**
     * DPLPMTUD changed the datagram size of [path][ConnectionEvent.MtuUpdated.path] to [mtu][ConnectionEvent.MtuUpdated.mtu] bytes of UDP payload (RFC 8899); after
     * a black hole it drops back to 1200. Also raised once at the start when the first path starts at `pathMtu { initial }`.
     */
    public class MtuUpdated internal constructor(
        /** The path whose datagram size changed. */
        public val path: PathId,
        /** The new datagram size, in bytes of UDP payload. */
        public val mtu: Int,
    ) : ConnectionEvent

    /** DATAGRAM payloads wait in [ConnectionCore.readDatagram] (RFC 9221): the first one arrived in an empty queue. */
    public object DatagramsReadable : ConnectionEvent

    /** [path][ConnectionEvent.PathValidated.path] answered our PATH_CHALLENGE (RFC 9000 section 8.2.3). */
    public class PathValidated internal constructor(
        /** The path that answered the challenge. */
        public val path: PathId,
    ) : ConnectionEvent

    /** [path][ConnectionEvent.PathFailed.path] never answered within the validation timeout (RFC 9000 section 8.2.4), or [reason][ConnectionEvent.PathFailed.reason] says why it could not be probed. */
    public class PathFailed
        internal constructor(
            /** The path that could not be validated. */
            public val path: PathId,
            /** Why the validation failed. */
            @property:ExperimentalKuicksilverApi public val reason: PathFailureReason,
        ) : ConnectionEvent {
            /** A validation that timed out ([PathFailureReason.ValidationTimeout]). */
            @OptIn(ExperimentalKuicksilverApi::class)
            internal constructor(path: PathId) : this(path, PathFailureReason.ValidationTimeout)
        }

    /** Packets now go to [new][ConnectionEvent.PathChanged.new] instead of [old][ConnectionEvent.PathChanged.old] (RFC 9000 section 9.3), for the given [reason][ConnectionEvent.PathChanged.reason]. */
    public class PathChanged internal constructor(
        /** The path packets went to before. */
        public val old: PathId,
        /** The path packets go to now. */
        public val new: PathId,
        /** Why the connection changed its path. */
        public val reason: PathChangeReason,
    ) : ConnectionEvent

    /**
     * Server: 0-RTT of this connection was accepted and its packets are read from now on, before the handshake completes;
     * client: the server accepted our 0-RTT (RFC 9001 section 4.6.2). Early data can be a replay (RFC 9846 section 8).
     */
    @ExperimentalKuicksilverApi
    public object EarlyDataAccepted : ConnectionEvent

    /**
     * Client: the server rejected our 0-RTT. Every stream we opened was reset (RFC 9001 section 4.6.2): nothing of them is
     * sent again, their IDs and the connection's credit start over from the server's new transport parameters, and the
     * application opens new streams for what it still wants to send.
     */
    @ExperimentalKuicksilverApi
    public object EarlyDataRejected : ConnectionEvent

    /**
     * Client with early data: a ticket for a later 0-RTT connection, with the server's transport parameters remembered
     * (RFC 9000 section 7.4.1). The receiver owns it: store it (single use) or close it.
     */
    @ExperimentalKuicksilverApi
    public class SessionTicket internal constructor(
        /** The ticket the server issued, to resume a later connection with. */
        public val ticket: QuicSessionTicket,
    ) : ConnectionEvent
}
