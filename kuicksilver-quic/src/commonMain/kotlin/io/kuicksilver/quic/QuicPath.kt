// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.ktor.network.sockets.InetSocketAddress
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import kotlinx.coroutines.flow.StateFlow

/**
 * One network path of a [QuicConnection] (RFC 9000 section 9): a local socket and the peer address it talks to.
 * The first path is the one the connection was established on; a client adds more with [QuicConnection.addPath],
 * validates them with [probe] and moves the connection with [switchTo]. A server only observes paths its client moves to.
 */
@SubclassOptInRequired(ExperimentalKuicksilverApi::class)
public interface QuicPath {
    /** The path's identifier within the connection, the one [ConnectionStats.currentPath] reports. */
    public val id: PathId

    /** The local address of the socket this path sends from. */
    public val localAddress: InetSocketAddress

    /** The peer address this path sends to (its own: another path of the connection may send elsewhere). */
    public val remoteAddress: InetSocketAddress

    /**
     * Unknown, Validating, Validated, Failed or Closed (RFC 9000 section 8.2), as the connection holds it. Validated is not
     * final: the state goes back to Validating while the connection validates the path again, as a server does with the path
     * a client left (section 9.3.3) or with an address it reverted to once that path can send.
     */
    public val state: StateFlow<PathState>

    /**
     * Sends a PATH_CHALLENGE and suspends until the path is validated (true) or gives up after the validation timeout (false).
     * A probe needs a connection ID from the peer that no other path used (RFC 9000 section 9.5): right after the handshake the peer's
     * NEW_CONNECTION_ID frames may still be on their way, so the probe first waits up to the validation timeout for one, and
     * fails with [PathFailureReason.NoSpareConnectionId] ([PathEvent.Failed.reason]) if none comes. The same holds on a server's
     * active path that waits for a connection ID of the client's after a failed validation: the probe returns false with that
     * reason if none comes within the validation timeout, and the path stays validated and active ([state] shows Validated
     * throughout, as nothing is sent until the ID comes). If the connection moves off that path meanwhile, the probe goes out
     * from there with the path's own ID, once the path can send and no sooner than its re-validation would: [state] then goes
     * to Validating, and the probe ends as any other does, with a [PathFailureReason.NoSpareConnectionId] if the path has no ID
     * of its own either. On a connection that ended, before the call or during it, the probe throws the connection's
     * [QuicException.ConnectionLost].
     */
    public suspend fun probe(): Boolean

    /**
     * Moves the connection to this validated path; the previous path stays as a fallback until it is closed. IllegalStateException when
     * the path is not validated, or while no unused connection ID of the peer is left for it (RFC 9000 section 9.5: "An endpoint MUST
     * NOT reuse a connection ID when sending from more than one local address"; the peer replaces a retired one within a round trip).
     * [QuicException.ConnectionLost] on a connection that ended.
     */
    public suspend fun switchTo()

    /** Forgets the path and closes its socket (asynchronously, on the endpoint loop). The active path cannot be closed: IllegalStateException. */
    public fun close()
}

/** What happens to a connection's paths; collect [QuicConnection.pathEvents]. */
public sealed interface PathEvent {
    /**
     * [path][PathEvent.Validated.path] answered our PATH_CHALLENGE (RFC 9000 section 8.2.3), or the handshake validated a path
     * it moved to. The path a connection opens on gets no event: the handshake validates it (section 8.1), and its
     * [QuicPath.state] reads Validated from then on.
     */
    public class Validated internal constructor(
        /** The path that was validated. */
        public val path: QuicPath,
    ) : PathEvent

    /**
     * [path][PathEvent.Failed.path] never answered within the validation timeout from its first PATH_CHALLENGE, 3 x the larger of both
     * PTOs (RFC 9000 section 8.2.4), or [reason][PathEvent.Failed.reason] says why it could not be probed: no connection ID to send
     * with ([PathFailureReason.NoSpareConnectionId]), or, on a server, an address that sent too little for any PATH_CHALLENGE
     * ([PathFailureReason.AntiAmplificationLimit]).
     */
    public class Failed
        internal constructor(
            /**
             * The path that could not be validated. With [PathFailureReason.NoSpareConnectionId] on a server's active path that
             * waits for an ID of the client's, only the probe gave up: the path stays validated and active, and must not be closed.
             */
            public val path: QuicPath,
            /** Why the validation failed. */
            @property:ExperimentalKuicksilverApi public val reason: PathFailureReason,
        ) : PathEvent {
            /** A validation that timed out ([PathFailureReason.ValidationTimeout]). */
            @OptIn(ExperimentalKuicksilverApi::class)
            internal constructor(path: QuicPath) : this(path, PathFailureReason.ValidationTimeout)
        }

    /**
     * The connection now sends on [new][PathEvent.Changed.new] instead of [old][PathEvent.Changed.old]: our own migration, the peer's, a NAT rebinding or a fallback after a failed
     * validation, as [reason][PathEvent.Changed.reason] says (RFC 9000 section 9).
     */
    public class Changed internal constructor(
        /** The path packets went to before. */
        public val old: QuicPath,
        /** The path packets go to now. */
        public val new: QuicPath,
        /** Why the connection changed its path. */
        public val reason: PathChangeReason,
    ) : PathEvent

    /**
     * The socket under [path][PathEvent.SocketLost.path] is gone ([cause][PathEvent.SocketLost.cause], a [SocketDefunctException]): iOS reclaimed it while the app was suspended, or
     * its interface went down. Reported once per path, for every path on that socket; the loop stops reading and writing it.
     * The connection itself stays open until its idle timeout: move it to a fresh socket with [QuicConnection.rebind] (or
     * [QuicConnection.migrate]); a [NetworkMigrator] does so on its own when the lost path is the active one.
     */
    @ExperimentalKuicksilverApi
    public class SocketLost internal constructor(
        /** The path whose socket was lost; its state is unchanged, but nothing goes through it any more. */
        public val path: QuicPath,
        /** What the socket reported. */
        public val cause: SocketDefunctException,
    ) : PathEvent {
        /** For logs. */
        override fun toString(): String = "SocketLost($path, ${cause.message})"
    }
}
