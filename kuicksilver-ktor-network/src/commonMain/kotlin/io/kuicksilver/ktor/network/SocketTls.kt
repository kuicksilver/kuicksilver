// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(InternalKuicksilverApi::class)

package io.kuicksilver.ktor.network

import io.ktor.network.sockets.Connection
import io.ktor.network.sockets.Socket
import io.ktor.network.sockets.SocketAddress
import io.ktor.network.sockets.openWriteChannel
import io.ktor.utils.io.ByteChannel
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.ClosedByteChannelException
import io.ktor.utils.io.InternalAPI
import io.ktor.utils.io.ReaderJob
import io.ktor.utils.io.WriterJob
import io.ktor.utils.io.discard
import io.ktor.utils.io.reader
import io.ktor.utils.io.writer
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.io.ConnectionEndedException
import io.kuicksilver.io.keptCancellation
import io.kuicksilver.io.keptCause
import io.kuicksilver.tls.Certificate
import io.kuicksilver.tls.SessionCache
import io.kuicksilver.tls.TlsConfig
import io.kuicksilver.tls.TlsConnection
import io.kuicksilver.tls.TlsException
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.isSilentPeerTimeout
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableJob
import kotlinx.coroutines.DelicateCoroutinesApi
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.DisposableHandle
import kotlinx.coroutines.GlobalScope
import kotlinx.coroutines.InternalCoroutinesApi
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.concurrent.Volatile
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.EmptyCoroutineContext
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * Wraps a connected ktor-network [Socket] in TLS as a client (module `kuicksilver-ktor-network`, ADR-0005): the
 * handshake completes before this returns; the result is a [Socket] whose channels carry plaintext.
 * Unlike ktor's own `Socket.tls`, this works on every platform and offers TLS 1.3, ALPN and pins.
 */
public suspend fun Socket.tls(
    config: TlsConfig,
    context: CoroutineContext = EmptyCoroutineContext,
): TlsSocket {
    if (config.role !=
        TlsRole.Client
    ) {
        throw TlsException.Config("Socket.tls needs a client configuration; use tlsServer for the server side")
    }
    return TlsSocket.start(this, config, context)
}

/**
 * [tls] with [sessions] as the session cache instead of [io.kuicksilver.tls.SessionCache.Default]: a client engine keeps the
 * tickets of each kind of peer in a cache of its own (the Ktor client's `https://` proxies apart from its origins).
 */
@InternalKuicksilverApi
public suspend fun Socket.tls(
    config: TlsConfig,
    context: CoroutineContext,
    sessions: SessionCache,
): TlsSocket {
    if (config.role != TlsRole.Client) {
        throw TlsException.Config("Socket.tls needs a client configuration; use tlsServer for the server side")
    }
    return TlsSocket.start(this, config, context, sessions = sessions)
}

/** Accepts TLS on a server-side [Socket] (after `ServerSocket.accept()`). */
public suspend fun Socket.tlsServer(
    config: TlsConfig,
    context: CoroutineContext = EmptyCoroutineContext,
): TlsSocket {
    if (config.role != TlsRole.Server) throw TlsException.Config("Socket.tlsServer needs a server configuration")
    return TlsSocket.start(this, config, context)
}

/**
 * [tlsServer] on a socket whose read channel the caller has opened already ([openDeliveringReadChannel]) and read a prefix
 * from: a PROXY protocol header, which arrives before the ClientHello. The TLS session reads [input] from where the caller
 * stopped, so bytes that came in the same segment as the prefix (the ClientHello, early records) are not lost.
 */
@InternalKuicksilverApi
public suspend fun Socket.tlsServer(
    config: TlsConfig,
    input: ByteReadChannel,
    context: CoroutineContext = EmptyCoroutineContext,
): TlsSocket {
    if (config.role != TlsRole.Server) throw TlsException.Config("Socket.tlsServer needs a server configuration")
    return TlsSocket.start(this, config, context, input)
}

/**
 * A [Socket] over a [TlsConnection]; closing it sends `close_notify` and closes the underlying socket.
 *
 * @property tls the TLS session underneath, for what [Socket] cannot express: the protocol version, the exporter
 *   (RFC 9846 section 7.5), the `tls-exporter` channel binding (RFC 9266) and key updates. Read and write through the
 *   socket's channels, not through `tls.input`/`tls.output` as well.
 *
 * Cancelling the socket's coroutine context (the scope it was opened in) ends its read relay and write pump, whose
 * channels then fail with [ConnectionEndedException.LocalClose], but does not release the socket: its descriptor and the
 * native session stay until [close] or `abort` (whoever owns the socket calls one of them).
 */
public class TlsSocket private constructor(
    private val raw: Socket,
    private val rawIn: ByteReadChannel,
    private val rawOut: ByteWriteChannel,
    public val tls: TlsConnection,
    /** The context of the coroutines of this socket. */
    override val coroutineContext: CoroutineContext,
    /** Accepted with [Socket.tlsServer]: [close] ends the write side right after close_notify. */
    private val server: Boolean = false,
) : Socket {
    /** The job of the underlying TCP socket. */
    override val socketContext: Job get() = raw.socketContext

    /** The local address of the underlying TCP socket. */
    override val localAddress: SocketAddress get() = raw.localAddress

    /** The remote address of the underlying TCP socket. */
    override val remoteAddress: SocketAddress get() = raw.remoteAddress

    /** The peer's verified certificate chain, leaf first; empty when it sent none (see [TlsConnection.peerCertificates]). */
    public val peerCertificates: List<Certificate> get() = tls.peerCertificates

    /** The chain this side presents on the connection, leaf first (see [TlsConnection.localCertificates]). */
    @ExperimentalKuicksilverApi
    public val localCertificates: List<Certificate> get() = tls.localCertificates

    /** See [TlsConnection.sniSelectedFor]. */
    @InternalKuicksilverApi
    public val sniSelectedFor: String? get() = tls.sniSelectedFor

    /** See [TlsConnection.sniSelectedAlpn]. */
    @InternalKuicksilverApi
    public val sniSelectedAlpn: List<String>? get() = tls.sniSelectedAlpn

    /** The application protocol agreed through ALPN (RFC 7301), or null when none was negotiated. */
    public val negotiatedAlpn: String? get() = tls.negotiatedAlpn

    /**
     * Opens the channel of the peer's plaintext, once per socket. It ends cleanly at the peer's `close_notify`: then
     * `isClosedForRead` becomes true once its bytes are read, and reads return -1, whatever this side does to the socket
     * afterwards (a `close`, an `abort`, a reset the write pump meets; one that races the arrival of `close_notify` may
     * report the end as a failure, never the reverse). When the session ends otherwise before
     * `close_notify` (a record that does not authenticate, a fatal alert, a reset, the socket closed or aborted by this
     * side), the plaintext received before the failure stays readable, and every read past it throws the failure: a
     * [ClosedByteChannelException] whose cause is the session's [TlsException] (a [ConnectionEndedException] when this side
     * ended the socket first). `isClosedForRead` stays false then, and `closedCause` holds the failure. So none of ktor's
     * read helpers (`readAvailable`, `read {}`, `peek`, `discard`, `copyTo`, `readRemaining`, `readLine`, `readBuffer`) can
     * take a failed session for a clean end (RFC 9846 section 6: only `close_notify` ends the data). Once a read threw the
     * failure, every later read throws it too, also when the relay flushed a last chunk as the socket ended under it.
     * Open it before the connection can fail: a channel opened after the end gets nothing but the failure.
     *
     * This member hides ktor's `openReadChannel` extension wherever the receiver's static type is [TlsSocket]. ktor's
     * extension itself (through a reference typed `Socket`, ktor's `Socket.connection()`, a Java caller of
     * `SocketsKt.openReadChannel`, code compiled against an earlier Kuicksilver) is refused: [attachForReading] throws an
     * [IllegalStateException] that names this method, since ktor's own channel lets a failed session pass for a clean end.
     *
     * @throws IllegalStateException when the read channel was opened already
     */
    public fun openReadChannel(): ByteReadChannel = openDeliveringReadChannel()

    /**
     * This socket's [Connection] with [openReadChannel]'s channel as its input, so a failed session is never a clean end
     * there either; hides ktor's `Socket.connection()` (refused on a [TlsSocket], as ktor's `openReadChannel` is). When
     * the write channel cannot be opened, the read channel just opened is cancelled with that failure (the socket's one
     * read channel is used up then, as with ktor's `connection()`).
     */
    public fun connection(): Connection {
        val input = openReadChannel()
        val output =
            try {
                openWriteChannel()
            } catch (e: Throwable) {
                input.cancel(e)
                throw e
            }
        return Connection(this, input, output)
    }

    /** Set by the one [attachForReading] this socket allows. */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val readAttached = kotlin.concurrent.atomics.AtomicBoolean(false)

    // written by attachForWriting, read by close(), which may run on another thread
    @Volatile private var attachedWriter: ReaderJob? = null

    /** The application's side of [attachedWriter], as given to [attachForWriting] (closeFromSocketClose). */
    @Volatile private var attachedChannel: ByteChannel? = null

    /** The writer of [attachedChannel] its owner named ([guardWriteChannel]). */
    @Volatile internal var writerGuard: WriterGuard? = null

    @Volatile private var closing = false

    /** Set once [close] began (not by an abort): [attachForReading], on any thread, then starts no relay. */
    @Volatile private var closeBegun = false

    /**
     * This side ended the socket: [close], [abort], or a failure of the application's own write channel ([failTls]). Only
     * then is a read or write past the end a [ConnectionEndedException.LocalClose]: a reset or a broken pipe the write pump
     * met first is the peer's end, and stays one ([transportFailure]).
     */
    @Volatile private var localEnd = false

    /** The transport's failure that ended the socket ([failTls] for a failure the write pump met, not the application's). */
    @Volatile private var transportFailure: Throwable? = null

    /** The cause [endPump] failed the application's write channel with: the pump's own end, never a failed stream. */
    @Volatile private var pumpEnd: Throwable? = null

    /** Runs in [attachForReading] between its checks and the relay's publication (tests: a close or an abort there). */
    @Volatile internal var beforeReadAttachForTest: (() -> Unit)? = null

    /** Runs in [attachForWriting] between its checks and the pump's publication (tests: a close or an abort there). */
    @Volatile internal var beforeWriteAttachForTest: (() -> Unit)? = null

    /** Runs in [attachForReading] once the relay started, before its publication and the link to the socket's cancellation. */
    @Volatile internal var afterReadRelayStartForTest: ((WriterJob) -> Unit)? = null

    /** Runs in [attachForWriting] once the pump started, before its publication and the link to the socket's cancellation. */
    @Volatile internal var afterWritePumpStartForTest: ((ReaderJob) -> Unit)? = null

    /**
     * Runs in the write pump once the application's channel has content, before the pump takes it (tests: the channel
     * failed and the socket closed there).
     */
    @Volatile internal var beforePumpTakesForTest: (() -> Unit)? = null

    /**
     * The bound of [close] in all; null: the close waits for the peer to take what is queued (then 3 s at most for its
     * close_notify). 3 s on a client ([Socket.tls]), none on a server ([Socket.tlsServer]): a server's fixed bound cut a slow
     * reader's last response short; whoever accepted the socket bounds it ([setCloseTimeout]).
     */
    @Volatile internal var closeTimeout: Duration? = null

    /** Ends [close]'s wait for the peer's close_notify when it completes ([stopAwaitingPeerCloseOn]); null: wait up to 3 s. */
    @Volatile internal var stopAwaitingPeer: Job? = null

    /**
     * The peer's plaintext goes to the application's channel. A session that failed (a reset, a TLS error) fails that
     * channel, not ends it: ktor's `copyTo` ends its loop on a source closed with a failure as on one closed cleanly and
     * returns normally, so a reset before the application opened its channel, or landing between two of its reads after
     * the last bytes, reached the application as a clean end, and a body delimited by the connection's close passed cut
     * for whole. The channel fails with the session's [TlsException] itself: ktor's channels wrap a failure in
     * `ClosedByteChannelException` where they hand it on, and a second wrapping (ktor's `copyTo` closed the channel with
     * the wrapped failure it caught) hid the [TlsException] two causes deep.
     *
     * Only the channel of [openReadChannel] (or [connection]) is accepted: it keeps the plaintext relayed before the
     * failure readable and fails every read past it (`ReadDelivery`). Any other channel (ktor's `openReadChannel` extension
     * through a reference typed `Socket`, ktor's `Socket.connection()`, a Java caller) is refused with an
     * [IllegalStateException], and so is a second channel: ktor's own `ByteChannel` can only be cancelled, which drops what
     * it held unread and makes ktor's `readAvailable`, `read {}`, `peek`, `discard`, `copyTo` and `readLine` return -1, null
     * or normally after the failure, as at a clean end; a second reader would split the plaintext.
     *
     * A channel opened once this side ended the socket ([close], [abort], a failed stream) gets nothing: it fails at
     * once with a [ConnectionEndedException.LocalClose], and no relay reads the session's input, which the close reads and
     * drops from then on (a second reader would race it and take the peer's bytes past the close). A relay that this
     * side's end stops (a read waiting as the socket closes) fails its channel with the same, never with its own
     * cancellation: a CancellationException reaching a reader that was not cancelled reads as its own cancellation.
     */
    @OptIn(InternalAPI::class)
    override fun attachForReading(channel: ByteChannel): WriterJob {
        check(readDelivery.delivers(channel)) {
            "a TlsSocket is read through TlsSocket.openReadChannel() (or TlsSocket.connection()); ktor's openReadChannel " +
                "extension, on a reference typed Socket, would let a failed TLS session pass for a clean end"
        }
        @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
        check(readAttached.compareAndSet(expectedValue = false, newValue = true)) { "reading channel has already been set" }
        ended()?.let { return closedForReading(channel, it) }
        // the relay runs under a job of its own, not under the socket's: a coroutine launched under a job that has ended, or
        // that an abort cancels before the coroutine ran, never runs, and ktor fails its channel with that cancellation
        // ("Parent job is Completed", a JobCancellationException) before this side's end could name itself. The socket's
        // end reaches the relay through [endRelay] (close, abort) or the end of the session's input instead
        if (coroutineContext[Job]?.isActive == false) return closedForReading(channel, readFailure())
        val relayParent = Job()
        val job =
            try {
                beforeReadAttachForTest?.invoke()
                relayTo(channel, relayParent)
            } catch (e: Throwable) {
                // no relay reads for the channel: the socket's one read channel is not used up
                @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
                readAttached.store(false)
                throw e
            }
        afterReadRelayStartForTest?.invoke(job)
        attachedReader = job
        // an end that came meanwhile (a close, an abort, a failed transport) may have looked for the relay before it was
        // set: it ends here then (both sides set their own flag before they read the other's, so one of them sees the
        // other's). It cannot read alongside the close's drop either way: the close cancels the session's input
        // (TlsConnection.cancelInput) once the relay it saw has ended, and a relay that came after reads only that input
        if (closeBegun || localEnd) endRelay(job, readEnd())
        // the relay's job is its own, so the socket's cancellation (its scope cancelled, its job failed) reaches it here; the
        // link goes with the relay. A failure of the TCP socket ends the session's input instead, and the relay with it
        // ([endAfterInput])
        val link =
            onSocketCancelled { c ->
                if (!isTransportFailure(c)) endRelay(job, ended() ?: if (c is CancellationException) readEnd() else c)
            }
        job.job.invokeOnCompletion { link?.dispose() }
        return job
    }

    /**
     * Runs [action] with the cause once the socket's job is cancelled or fails (at once when it is already), not when it
     * completes normally; null when the context has no job.
     */
    // the three-argument invokeOnCompletion is the only way to run before the job's children complete (onCancelling); it is
    // marked InternalCoroutinesApi, so every argument is passed: a call with defaults would compile to the synthetic
    // `$default` bridge, which is not part of the member's stable shape across kotlinx.coroutines lines
    @OptIn(InternalCoroutinesApi::class)
    private fun onSocketCancelled(action: (Throwable) -> Unit): DisposableHandle? =
        coroutineContext[Job]?.invokeOnCompletion(onCancelling = true, invokeImmediately = true, handler = { c ->
            if (c != null) action(c)
        })

    /** The socket's job is the TCP socket's, which failed with [cause]: the transport's failure, no cancellation. */
    private fun isTransportFailure(cause: Throwable): Boolean =
        cause !is CancellationException && coroutineContext[Job] === raw.socketContext

    /**
     * The socket's job is being cancelled (its scope cancelled, an abort): the pumps' cancellations come from that end. Not
     * when it failed with the transport. Asked of the job itself: a pump may come here once the job has failed and before
     * its handlers ran.
     */
    private fun socketCancelling(): Boolean {
        if (this.coroutineContext[Job]?.isCancelled != true) return false
        var byTransport = false
        onSocketCancelled { byTransport = isTransportFailure(it) }?.dispose() // cancelled already: runs here, at once
        return !byTransport
    }

    /** Why the socket ended, once it did: this side's end ([readEnd]) or the transport's failure; null while it stands. */
    private fun ended(): Throwable? = if (closeBegun || localEnd) readEnd() else transportFailure

    /**
     * The failure the TCP socket ended with, also before anything of the TLS socket met it; null while it stands and when it
     * was closed or cancelled. Its job may complete normally after a failure: its loops keep that in their channels.
     */
    @OptIn(InternalCoroutinesApi::class)
    private fun rawFailure(): Throwable? {
        if (raw.socketContext.isActive) return null
        var failure: Throwable? = null
        // ended already: runs here, at once
        raw.socketContext.invokeOnCompletion(onCancelling = true, invokeImmediately = true, handler = { failure = it }).dispose()
        return (failure ?: rawOut.closedCause ?: rawIn.closedCause).takeIf { it !is CancellationException }
    }

    /** What the application's read channel fails with as the socket ends: this side's end unless the transport failed. */
    private fun readFailure(): Throwable = ended() ?: rawFailure() ?: readEnd()

    /** [readFailure] of the write channel. */
    private fun writeFailure(): Throwable = writeEnded() ?: rawFailure() ?: writeEnd()

    /**
     * The application's channel of a socket that ended: it fails at once with [cause], nothing is read for it. The channel
     * fails here, before any coroutine: one launched under the socket's job, completed by then, would never run. The
     * writer job returned, outside that job, has nothing left to do.
     */
    private fun closedForReading(
        channel: ByteChannel,
        cause: Throwable,
    ): WriterJob {
        readDelivery.failFromOutside(channel, cause)
        @OptIn(DelicateCoroutinesApi::class)
        return GlobalScope.writer(Dispatchers.Unconfined, channel) {}
    }

    /**
     * Stops [relay] for the socket's end: its channel fails with [cause] first, so that the relay's cancellation, which the
     * channel would otherwise take as its cause, finds it closed (ktor's channels keep their first cause). It may be called
     * before the relay ran at all, and more than once. A channel of [openReadChannel] keeps what the relay delivered
     * before readable, and fails the reads past it with [cause] (`ReadDelivery.failFromOutside`), also for a transport
     * failure the write pump met first ([abortTls]); a cancel would have dropped those bytes and let a later read see a
     * clean end (-1). A relay that already ended at the peer's close_notify keeps that clean end: [cause] is not recorded
     * then.
     */
    private fun endRelay(
        relay: WriterJob,
        cause: Throwable,
    ) {
        readDelivery.failFromOutside(relay.channel, cause)
        relay.job.cancel()
    }

    @OptIn(InternalAPI::class)
    private fun relayTo(
        channel: ByteChannel,
        parent: CompletableJob,
    ): WriterJob {
        val relay =
            writer(coroutineContext + parent, channel) {
                relay(channel)
            }
        relay.job.invokeOnCompletion { parent.complete() }
        return relay
    }

    /** One turn of [relay], false at the source's end; a method of its own for Android 7 (docs/spec/art7-deopt-loops.md). */
    @OptIn(InternalAPI::class)
    private suspend fun relayOnce(
        source: ByteReadChannel,
        channel: ByteChannel,
        room: Job,
    ): Boolean {
        if (source.readBuffer.exhausted() && !source.awaitContent()) return false
        source.readBuffer.transferTo(channel.writeBuffer)
        channel.flushWriteBuffer()
        try {
            withContext(room) { channel.flush() }
        } catch (e: CancellationException) {
            currentCoroutineContext().ensureActive()
            if (!room.isCancelled) throw e
            // the transport failed: the rest is taken without waiting for the application to read
        }
        return true
    }

    @OptIn(InternalAPI::class)
    private suspend fun relay(channel: ByteChannel) {
        val source = relaySourceForTest ?: tls.input
        // a child of the relay, so that its cancellation ends the wait for room as well
        val room = Job(currentCoroutineContext()[Job])
        val link = noWaitForRoom.invokeOnCompletion { room.cancel() }
        try {
            do {
                val more = relayOnce(source, channel, room)
            } while (more)
            source.closedCause?.let { throw it }
        } catch (e: CancellationException) {
            // the close cancels the session's input under a relay that came after it (TlsConnection.cancelInput), and the
            // socket's end cancels the relay: the channel takes this side's end, not that cancellation
            // (the session's input pump can be cancelled with the socket, and reach an idle relay before the link above runs)
            if (localEnd || socketCancelling()) {
                readDelivery.fail(channel, readFailure())
            } else {
                // the relay's own job cancelled: Ktor's writer {} would cancel the channel with the JobCancellationException,
                // which ktor-io drops on Android and a JVM without -ea, and flushAndClose it: the reader saw a clean end
                readDelivery.fail(channel, keptCancellation(e))
            }
            throw e
        } catch (e: Throwable) {
            // this side ended the socket ([abortTls] ends the session under the relay, a failed stream of the application's
            // as well): the channel fails with that end, not with what the ended session reports ("connection closed").
            // A failure of the transport is reported as the session saw it. The socket's cancellation is this side's end as
            // well: it ends the session, whose input may fail with "connection closed" (the session closed as well), and a
            // relay that met that before the link to the cancellation reported it as the session's failure
            if (localEnd || socketCancelling()) {
                readDelivery.fail(channel, readFailure())
                throw CancellationException("the TLS socket is closed", e)
            }
            val failure = if (e is ClosedByteChannelException) e.sessionFailure() else e
            // before the writer's own cancel, which then finds the channel closed: what was relayed stays readable
            readDelivery.fail(channel, failure)
            throw failure
        } finally {
            link.dispose()
            room.cancel() // the relay waits for its children
        }
        // the session's input ended cleanly under this side's end ([abortTls] closes the session)
        endOfRelay()?.let {
            readDelivery.fail(channel, it)
            throw CancellationException("the TLS socket ended")
        }
        // the relay's own job cancelled as the session's input ended under it (its pumps go with it): Ktor's writer {}
        // would hand the channel the JobCancellationException after this block, dropped on Android and a JVM without -ea
        try {
            currentCoroutineContext().ensureActive()
        } catch (e: CancellationException) {
            // this side's end, when one raced the cancellation, is named as itself (its LocalClose)
            readDelivery.fail(channel, endOfRelay() ?: keptCancellation(e))
            throw e
        }
        // the peer's close_notify: a complete stream, which no later end of the socket (a close, an abort, a reset the
        // write pump meets) turns into a failure (RFC 9846 section 6.1). Recorded before Ktor's writer {} closes the channel
        readDelivery.endCleanly(channel)
    }

    /**
     * What the relay reports instead of a clean end once this side ended the socket under it; null else. A failed transport
     * is no reason: the session's input ends cleanly at the peer's close_notify only, which came before it then.
     */
    private fun endOfRelay(): Throwable? = if (localEnd) readEnd() else null

    /** Cancelled once the transport failed: the relay then waits for no room in the application's channel ([endAfterInput]). */
    private val noWaitForRoom = Job()

    /** Tests: what the relay reads instead of the session's input. */
    @Volatile internal var relaySourceForTest: ByteReadChannel? = null

    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val endingAfterInput = kotlin.concurrent.atomics.AtomicBoolean(false)

    /**
     * Ends the socket whose transport failed ([transportFailure]), first what the peer sent before: the session's input
     * holds it, or still decrypts it, and ends by itself, since the transport brings nothing more. The relay hands all of
     * it to the application's channel at once, without waiting for room there (it is bounded by what the session and the
     * transport's channel held), and fails the channel after it. Then, after [ALERT_CLOSE_TIMEOUT] at the latest,
     * everything is released ([abortTls]), whether the application reads or not.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class, DelicateCoroutinesApi::class)
    private fun endAfterInput() {
        if (!endingAfterInput.compareAndSet(expectedValue = false, newValue = true)) return
        closing = true
        noWaitForRoom.cancel()
        // outside the socket's scope, whose job may have failed with the transport
        GlobalScope.launch(Dispatchers.Default) {
            awaitRelayEnd()
            abortTls(local = false)
        }
    }

    /** Waits, a while at most, until the relay took all of the session's input. */
    private suspend fun awaitRelayEnd() {
        withTimeoutOrNull(ALERT_CLOSE_TIMEOUT) { attachedReader?.job?.join() }
    }

    /** This side ended the socket: what a read gets from then on. */
    private fun readEnd(): ConnectionEndedException.LocalClose =
        ConnectionEndedException.LocalClose("the TLS socket is closed: nothing more is read")

    /** This side ended the socket: what a write gets from then on. */
    private fun writeEnd(): ConnectionEndedException.LocalClose =
        ConnectionEndedException.LocalClose("the TLS socket is closed: nothing more is written")

    /**
     * The relay above, once attached: [close] and [abortTls] end it. It may wait for room in the application's channel:
     * an application that stopped reading would hold it for good otherwise.
     */
    @Volatile private var attachedReader: WriterJob? = null

    /** How the relay above fails the application's channel ([openDeliveringReadChannel]). */
    internal val readDelivery: ReadDelivery = ReadDelivery()

    /** The [TlsException] under ktor's wrappers (and, on the JVM in debug mode, their stack-trace-recovery copies), else this. */
    private fun ClosedByteChannelException.sessionFailure(): Throwable {
        var c: Throwable? = cause
        while (c is ClosedByteChannelException) c = c.cause
        return c as? TlsException ?: this
    }

    /**
     * The application's plaintext goes through the TLS session to the raw socket. When the application's channel fails
     * (a handler that threw mid-response), the connection ends after what was sent with the fatal alert internal_error where
     * OpenSSL can send one (a TLS 1.3 server, a TLS 1.2 client), with `close_notify` where it cannot (a TLS 1.3 client, a TLS
     * 1.2 server), and a FIN behind either (RFC 9846 section 6.1; `failTls`); with a reset when neither could leave
     * (`abortTls`). After `close_notify` a peer cannot tell from TLS that the stream was cut: a protocol whose messages end
     * with the connection alone needs an end mark of its own. A channel closed normally ends with `close_notify` on [close].
     *
     * A channel opened once this side ended the socket ([close], [abort], a failed stream) fails at once with a
     * [ConnectionEndedException.LocalClose] and starts no pump: a pump launched under the socket's completed job never ran
     * (the application's write failed with a JobCancellationException), and one started while the close is under way
     * met the session's closed output and failed the stream, which turns the graceful close into an alert (RFC 9846
     * section 6.1). Only a failure of the application's own channel fails the stream with internal_error: one the pump
     * meets in the session's output while the socket ends (a close under way, an abort) is that end, and a transport
     * failure (a reset, a broken pipe) is the peer's end, reported as such to the reader too.
     */
    @OptIn(InternalAPI::class)
    override fun attachForWriting(channel: ByteChannel): ReaderJob {
        writeEnded()?.let { return closedForWriting(channel, it) }
        // as for the read relay: the pump runs under a job of its own, ended by [endPump] (close, abort), its channel's end
        // or the session's output
        if (coroutineContext[Job]?.isActive == false) return closedForWriting(channel, writeFailure())
        val pumpParent = Job()
        beforeWriteAttachForTest?.invoke()
        val pump =
            reader(coroutineContext + pumpParent, channel) {
                var appFailure = false

                // a cancellation the application's channel failed with (a handler cancelled, a cause kept as a cancellation,
                // keptCause) is the application's failure too, as any other: not the pump's own (its job cancelled, this
                // side's end, pumpEnd). Taken for the pump's own, no alert told the peer (RFC 9846 section 6.1)
                suspend fun fromChannel(e: CancellationException): Boolean =
                    channel.closedCause != null &&
                        currentCoroutineContext().isActive &&
                        pumpEnd.let { end -> end == null || generateSequence<Throwable>(e) { it.cause }.none { it === end } }
                try {
                    // ktor's copyTo, without its close of the destination with the failure: closing the TLS output sends
                    // close_notify, which would race the abort
                    while (true) {
                        val more =
                            try {
                                !channel.readBuffer.exhausted() || channel.awaitContent()
                            } catch (e: CancellationException) {
                                if (fromChannel(e)) appFailure = true
                                throw e
                            } catch (e: Throwable) {
                                appFailure = true
                                throw e
                            }
                        if (!more) break
                        beforePumpTakesForTest?.invoke()
                        // the application's channel may fail between the wait above and this take (its handler threw):
                        // that failure is the application's too. Taken for a failure of the session's output, it ended the
                        // pump as the close's own end when a close had begun, and the close sent close_notify where an
                        // alert was due (RFC 9846 section 6.1)
                        val taken =
                            try {
                                channel.readBuffer
                            } catch (e: CancellationException) {
                                if (fromChannel(e)) appFailure = true
                                throw e
                            } catch (e: Throwable) {
                                appFailure = true
                                throw e
                            }
                        taken.transferTo(tls.output.writeBuffer)
                        tls.output.flush()
                    }
                    channel.closedCause?.let {
                        appFailure = it !is CancellationException || fromChannel(it)
                        throw it
                    }
                } catch (e: Throwable) {
                    val ours = pumpEnd?.let { end -> generateSequence(e) { it.cause }.any { it === end } } ?: false
                    when {
                        ours -> {}

                        // before the cancellation below: an application's channel cancelled with a CancellationException
                        // failed its stream as any other failure does
                        appFailure -> {
                            failTls(e, applicationFailure = true)
                        }

                        e is CancellationException -> {
                            // ended for the socket's end: the channel takes that end, not the pump's cancellation
                            if (closeBegun || localEnd || socketCancelling()) channel.cancel(keptCause(pumpEndCause()))
                        }

                        // the session's output ended under this side's end (an abort closes it under the pump, the socket's
                        // cancellation ends the session before the link to it ran): no stream failed, and the application's
                        // channel gets that end, not the closed output's "connection closed"
                        closeBegun || localEnd || socketCancelling() -> {
                            channel.cancel(keptCause(pumpEndCause()))
                        }

                        // the transport failed under the pump: the peer's end
                        else -> {
                            failTls(e, applicationFailure = false)
                            channel.cancel(keptCause(pumpEndCause()))
                        }
                    }
                    throw e
                }
                tls.output.flushAndClose()
            }
        pump.job.invokeOnCompletion { pumpParent.complete() }
        afterWritePumpStartForTest?.invoke(pump)
        attachedChannel = channel
        attachedWriter = pump
        // an end that came meanwhile may have looked for the pump before it was set: it ends here then, without a failed
        // stream (the pump writes nothing into the ended session, and a graceful close stays one)
        writeEnded()?.let { endPump(pump, it) }
        // as for the relay: the socket's cancellation ends the pump, without a failed stream
        val link = onSocketCancelled { c -> endPump(pump, writeEnded() ?: if (c is CancellationException) writeEnd() else c) }
        pump.job.invokeOnCompletion { link?.dispose() }
        return pump
    }

    /** Why a write fails once the socket ended: this side's end ([writeEnd]) or the transport's failure; null while it stands. */
    private fun writeEnded(): Throwable? = if (closeBegun || localEnd) writeEnd() else transportFailure

    /** The application's write channel of a socket that ended: it fails at once with [cause], nothing is sent from it. */
    private fun closedForWriting(
        channel: ByteChannel,
        cause: Throwable,
    ): ReaderJob {
        channel.cancel(keptCause(cause))
        @OptIn(DelicateCoroutinesApi::class)
        return GlobalScope.reader(Dispatchers.Unconfined, channel) {}
    }

    /**
     * Stops [pump] for the socket's end: the application's channel fails with [cause] (a writer waiting for room gets it,
     * not the pump's cancellation), and the pump, which then finds the channel failed by this side, fails no stream.
     */
    private fun endPump(
        pump: ReaderJob,
        cause: Throwable,
    ) {
        if (pumpEnd == null) pumpEnd = cause
        pump.channel.cancel(keptCause(pumpEnd))
        pump.job.cancel()
    }

    /** The cause the write channel fails with for the socket's end, [pumpEnd] once one was chosen. */
    private fun pumpEndCause(): Throwable = pumpEnd ?: writeFailure().also { pumpEnd = it }

    /**
     * Graceful: pending plaintext is encrypted and flushed, `close_notify` is sent, then the raw socket closes; on a server
     * the raw socket's write side ends right after `close_notify` (its FIN), and the client's `close_notify` or FIN is
     * awaited only after that (at most 3 s), so a client that never answers does not hold the FIN back. Runs in the
     * socket's scope. On a client ([Socket.tls]) bounded: when the raw socket has not closed after 3 s in all (a peer that
     * stopped reading holds the flush, `close_notify` and the raw socket's last write), what is still queued is dropped, the
     * TLS session is freed and the raw socket is aborted as by [abort], which releases its descriptor. On a server ([Socket.tlsServer]) the close
     * waits for the client to take the last response, however slowly it reads; whoever accepted the socket bounds it.
     * The application reads nothing after the close: what the peer still sends is read and dropped from then on, so the
     * wait for its `close_notify` lasts while the peer sends, not while nobody reads (RFC 9846 section 6.1 lets either side
     * close its read side without waiting; reading on avoids resetting the connection under the peer's unread input). On a
     * client the drop stops past 256 KiB (`TlsConnection.INPUT_DROP_LIMIT`) and the close comes under the rest: a response
     * nobody reads is cut, not downloaded until the bound. On a server it goes on until the client's `close_notify`, its FIN
     * or the close's end, which whoever accepted the socket bounds: a reset could erase the last response. To
     * keep reading after the request, close only the write channel ([openWriteChannel]'s `flushAndClose`): `close_notify`
     * is sent and the read channel delivers the rest until the peer's. Once the socket's coroutine context was cancelled,
     * the TLS session has ended with it and no `close_notify` can be sent: the close then resets the connection at once,
     * as `abort` does, and releases the raw socket.
     */
    override fun close() {
        closeBegun = true
        localEnd = true
        if (closing) return
        closing = true
        // the socket's context cancelled (its scope, its job failed): a coroutine launched in it never runs, nor its finally,
        // and the raw socket stayed open until an abort. The session ended with that job (its pumps, its native state), so
        // no close_notify can be sent any more: the connection is reset as by [abort], not ended with a FIN a peer could take
        // for a complete stream (RFC 9846 section 6.1: close_notify before the write side closes, unless an error alert was)
        if (coroutineContext[Job]?.isActive == false) {
            abortTls()
            return
        }
        val bound = closeTimeout
        if (bound != null) {
            @OptIn(DelicateCoroutinesApi::class)
            GlobalScope.launch(Dispatchers.Default) {
                // outside the socket's scope: its job completes only after the graceful close below (a child) has ended
                if (withTimeoutOrNull(bound) { raw.socketContext.join() } == null) abortTls()
            }
        }
        val teardown =
            launch {
                teardownStarted = true
                gracefulClose(bound)
            }
        teardownForTest = teardown
        // cancelled between the check above and its start, the close never ran: the connection is reset as above
        teardown.invokeOnCompletion { if (!teardownStarted) runCatching { abortTls() } }
    }

    /** Set once [close]'s teardown runs in the socket's scope (a cancellation before that never runs it). */
    @Volatile private var teardownStarted = false

    /** [close]'s teardown, once launched (tests: [closeStateForTest]). */
    @Volatile private var teardownForTest: Job? = null

    /** The close's progress, for a test that timed out waiting for the connection's end; the raw socket's is the caller's. */
    internal fun closeStateForTest(): String =
        "closing=$closing closeBegun=$closeBegun localEnd=$localEnd teardownStarted=$teardownStarted " +
            "teardown=$teardownForTest failedEndTaken=$failedEndTaken pumpEnd=$pumpEnd writer=${attachedWriter?.job} " +
            "reader=${attachedReader?.job} job=${coroutineContext[Job]} closeNotifySent=${tls.closeNotifySent} " +
            "alertSent=${tls.alertSent} peerAlerted=${tls.peerAlerted} pumpsEnded=${tls.pumpsEnded} " +
            "transportOutputClosed=${tls.transportOutputClosed}"

    /** [close]'s teardown, in the socket's scope: close_notify, then the raw socket closes (within [bound], when set). */
    private suspend fun gracefulClose(bound: Duration?) {
        try {
            // the application reads no more: its relay ends, and the session's input is cancelled, so that what is still
            // coming is read and dropped (TlsConnection.cancelInput) and the peer's close_notify is not held behind it
            // (and the peer's writes behind that) until the bound (a client's session stops reading past 256 KiB
            // dropped, and the close comes under the rest); a relay attached as the close began fails on the cancelled
            // input, so nothing reads it alongside the drop
            attachedReader?.let {
                endRelay(it, readEnd())
                it.job.join()
            }
            tls.cancelInput(CancellationException("the TLS socket is closed: nothing more is read"))
            attachedWriter?.let { rj ->
                // attachedChannel is stored before attachedWriter (attachForWriting), so it is there whenever the writer is
                runCatching { attachedChannel?.closeFromSocketClose(writerGuard) }
                rj.job.join()
            }
            // a server's FIN follows its close_notify at once, and the client's close_notify (or its FIN) is awaited
            // after it (RFC 6455 section 5.5.1: "The server MUST close the underlying TCP connection immediately"; RFC
            // 9112 section 9.6: the write side first, then reading until the client closes); a client's FIN waits
            // for the server's close_notify, as before
            val finAtOnce: (suspend () -> Unit)? =
                if (server) {
                    // under the session's drain lock: the drainer pump may still write rawOut (closeTransportOutput). Only
                    // after close_notify left: afterSent runs once the writer pump ended, also when it failed without it
                    { if (tls.closeNotifySent) runCatching { tls.closeTransportOutput() } }
                } else {
                    null
                }
            tls.shutdown(drainTimeout = bound, stopAwaitingPeer = stopAwaitingPeer, afterSent = finAtOnce)
        } finally {
            if (failedEndTaken) {
                // the application's stream failed and failTls sent its last word: that end owns the transport (its FIN, its
                // linger, its close), and this close leaves it alone
                tls.close()
            } else {
                endGracefulClose()
            }
        }
    }

    /** [gracefulClose]'s end of the transport, once its waits are over or cut. */
    private suspend fun endGracefulClose() {
        // an alert ksl raised reading the peer's records (bad_record_mac) goes out before the transport ends, whether or
        // not the drainer pump ran since (bounded; also when this close was cancelled)
        if (tls.alertUnsent) withContext(NonCancellable) { tls.sendPendingAlert(ALERT_CLOSE_TIMEOUT) }
        if (tls.mayEndTransport) {
            tls.close()
            // everything handed to the socket's write channel reaches the wire before FIN; under the session's drain
            // lock, since close() does not wait for the pumps, which may still be inside a drain into rawOut
            runCatching { tls.closeTransportOutput() }
            // after this side's fatal alert, what the peer still sends is read and dropped for a while before the
            // close: a close over unread input resets, and the reset can erase the alert before the peer read it. The
            // linger reads rawIn, so only once the session's reader pump no longer does (two readers of one ktor channel
            // move its buffer under each other); pumps that do not stop within the bound leave a reset instead
            // whether the pumps stopped is read from the session, not from the bounded wait's result: a bound that fires just
            // as they stopped must not reset a connection whose alert went out
            // the same after a renegotiation attempt on h2 (RFC 9113 section 9.2.1), where the session stopped reading at the
            // attempt and the HTTP/2 layer's GOAWAY and close_notify have left since: what the peer sent after its attempt
            // is unread, and the reset would erase the GOAWAY (section 5.4.1: "An endpoint that encounters a connection
            // error SHOULD first send a GOAWAY frame")
            val afterAlert = tls.alertSent && !tls.closeNotifySent
            val unread = afterAlert || tls.inputEndedUnread
            if (unread) withContext(NonCancellable) { withTimeoutOrNull(ALERT_CLOSE_TIMEOUT) { tls.closeAndAwaitPumps() } }
            val stopped = !unread || tls.pumpsEnded
            if (stopped) {
                if (unread) runCatching { lingerOnce() }
                raw.close()
            } else {
                abortTls()
            }
        } else {
            // no close_notify left (the socket's scope cancelled under the close's waits, the bound passed first, the
            // session failed): a FIN would be against RFC 9846 section 6.1
            // ("Each party MUST send a "close_notify" alert before closing its write side of the connection, unless
            // it has already sent some error alert"). The connection is reset instead, as by abort. Unless failTls took the
            // end meanwhile (the application's stream failed under this close): its alert or close_notify has left, and its own
            // FIN, linger and close follow it; a reset here could erase that before the peer read it
            if (failedEndTaken) tls.close() else abortTls()
        }
    }

    /** Set by [failTls] once its alert or close_notify left: it ends the transport, not [close]. */
    @Volatile private var failedEndTaken = false

    /** Claimed by the one linger of this socket ([lingerOnce]). */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private val lingerClaimed = kotlin.concurrent.atomics.AtomicBoolean(false)

    /**
     * Tests: runs as a linger after an alert starts, with whether the session's pumps had all ended then (the linger reads
     * the transport's input, which the reader pump must no longer read).
     */
    @Volatile internal var lingerStartForTest: ((pumpsEnded: Boolean) -> Unit)? = null

    /**
     * Reads and drops what the peer still sends after this side's alert, or a failed stream's close_notify, or after the
     * session stopped reading at a renegotiation attempt on `h2` ([lingerAfterAlert]), at most once per socket: a second
     * linger would read the transport's input beside the first. The caller has stopped the session's pumps.
     */
    @OptIn(kotlin.concurrent.atomics.ExperimentalAtomicApi::class)
    private suspend fun lingerOnce() {
        if (!lingerClaimed.compareAndSet(expectedValue = false, newValue = true)) return
        lingerStartForTest?.invoke(tls.pumpsEnded)
        rawIn.lingerAfterAlert(ALERT_LINGER)
    }

    /** Closes the socket, like [close]. */
    override fun dispose(): Unit = close()

    /** The socket under the TLS session ([bytesSent]). */
    internal val rawSocket: Socket get() = raw

    /**
     * Ends the connection at once ([abort], and [close] past its bound): the TLS session is released without
     * `close_notify`, which ends the pumps, and the raw socket is aborted. Cancelling the raw socket's job is not enough:
     * its descriptor closes only once `close()` was called and both of its loops have ended, and on the JVM a write loop
     * facing a full send buffer does not see a cancellation (it spins in `SocketChannel.write`). [local] false: the
     * transport failed ([transportFailure]), and the application's channels get that failure instead of a LocalClose.
     */
    internal fun abortTls(local: Boolean = true) {
        if (local) localEnd = true
        closing = true
        // the application's pumps first, so that their channels take this end before the closed session's own failure
        attachedWriter?.let { endPump(it, writeFailure()) }
        attachedReader?.let { endRelay(it, readFailure()) }
        // the raw socket first: the session's close ends its output, and a raw writer still draining would send a FIN
        // ahead of the reset
        @OptIn(InternalKuicksilverApi::class)
        raw.abort()
        tls.close()
        // and the application's pumps once more (an attach that published meanwhile): the write pump waits for the
        // application's next bytes, the read relay for room in its channel; neither would end otherwise
        attachedWriter?.let { endPump(it, writeFailure()) }
        attachedReader?.let { endRelay(it, readFailure()) }
    }

    /**
     * Ends the connection after the application's stream failed with [cause]: after everything sent before, the session
     * sends internal_error (a TLS 1.3 server, a TLS 1.2 client) or, where OpenSSL has no alert to send, close_notify
     * ([TlsConnection.abortOutput]; RFC 9846 section 6.1). The raw socket then sends a FIN, reads and drops what the peer
     * still sends until it closes ([lingerAfterAlert]: a reset over that input could erase those last records before the
     * peer read them), and closes; it is reset when it has not closed after [ALERT_CLOSE_TIMEOUT] (a peer that stopped
     * reading). When the transport took neither within that bound, the connection is reset at once (`abortTls`).
     * [applicationFailure] false: the pump met the transport's failure (a reset, a broken pipe), which is the peer's end,
     * not this side's: the reader gets it, not a LocalClose.
     */
    private suspend fun failTls(
        cause: Throwable,
        applicationFailure: Boolean,
    ) {
        if (applicationFailure) {
            localEnd = true
        } else if (transportFailure == null) {
            // as the relay reports a session failure: from under ktor's wrappers, so the reader's error has one shape
            // whichever side saw the reset first
            transportFailure = if (cause is ClosedByteChannelException) cause.sessionFailure() else cause
        }
        val ended = runCatching { tls.abortOutput(cause, ALERT_CLOSE_TIMEOUT) }.getOrDefault(false)
        if (!ended) {
            if (applicationFailure) abortTls() else endAfterInput()
            return
        }
        // this end owns the transport from here (the FIN, the linger, the close): a close under way leaves it alone
        failedEndTaken = true
        closing = true
        if (applicationFailure) tls.close() else noWaitForRoom.cancel()
        @OptIn(DelicateCoroutinesApi::class)
        GlobalScope.launch(Dispatchers.Default) {
            // outside the socket's scope, whose job ends only after this pump: a FIN after the last record, then what the
            // peer still sends is read and dropped until it closes (lingerAfterAlert, once the session's pumps no longer
            // read), bounded
            if (!applicationFailure) {
                awaitRelayEnd() // as in [endAfterInput]
                tls.close()
            }
            val closed =
                withTimeoutOrNull(ALERT_CLOSE_TIMEOUT) {
                    // under the drain lock: the session's close above does not wait for the drainer pump (closeTransportOutput)
                    runCatching { tls.closeTransportOutput() }
                    tls.closeAndAwaitPumps()
                    lingerOnce()
                    raw.close()
                    raw.socketContext.join()
                }
            if (closed == null) abortTls(local = applicationFailure)
        }
    }

    init {
        // last in the class: the TCP socket may have ended already, and the handlers run here then
        onSocketCancelled { c ->
            if (isTransportFailure(c)) {
                if (transportFailure == null) transportFailure = c
                endAfterInput()
            }
        }
        // ended under the session, its job without a failure: the session's input ends as well
        raw.socketContext.invokeOnCompletion { c ->
            if (c == null && !closing) {
                if (transportFailure == null) transportFailure = rawFailure()
                endAfterInput()
            }
        }
    }

    /** The factory behind [Socket.tls] and [Socket.tlsServer]; internal, so no empty companion is part of the public ABI. */
    internal companion object {
        /** How long a client's [close] may take in all before it stops waiting for the peer. */
        internal val CLOSE_TIMEOUT: Duration = 3.seconds

        /** How long a failed stream's last record (internal_error, close_notify) and FIN may take to leave before a reset instead. */
        internal val ALERT_CLOSE_TIMEOUT: Duration = 3.seconds

        /**
         * How long a server's failed handshake, or a failed stream's alert, reads and drops what the peer still sends before
         * the socket closes ([lingerAfterAlert]).
         */
        internal val ALERT_LINGER: Duration = 2.seconds

        /**
         * [ALERT_LINGER] for a client's failed handshake: shorter, since the error reaches the application only after it. A
         * server has sent its whole flight before the client's alert, so little is in flight; the server closes on the alert
         * (RFC 9846 section 6.2), and its FIN usually ends the wait at once.
         */
        internal val CLIENT_ALERT_LINGER: Duration = 250.milliseconds

        /** How much a failed handshake reads and drops at most before the socket closes ([lingerAfterAlert]). */
        internal const val ALERT_LINGER_BYTES: Long = 256L * 1024

        /**
         * After a fatal alert (a failed handshake, a failed stream) or a failed stream's close_notify, whose FIN is on its
         * way: reads and drops what the peer still sends until it closes too, for [bound] and [ALERT_LINGER_BYTES] at most,
         * before the socket closes. Nothing of it reaches TLS: the session has ended, and only the transport is drained. A
         * close over input that is unread, or that arrives after it, makes the kernel answer with a reset, and a reset can
         * erase the alert from the peer's receive buffer before the peer read it (Windows discards what it has not
         * delivered): a client that had sent its request right after its Finished (TLS 1.3, a server that requires a
         * certificate it did not send) saw "connection aborted" instead of certificate_required. The close is staged as RFC
         * 9112 section 9.6 describes for the last response: the write side first, then reading until the peer's close, then
         * the full close.
         */
        private suspend fun ByteReadChannel.lingerAfterAlert(bound: Duration) {
            try {
                withTimeoutOrNull(bound) { discard(ALERT_LINGER_BYTES) }
            } catch (_: CancellationException) {
                currentCoroutineContext().ensureActive() // a cancelled caller; a channel cancelled under it is no reason to stop
            } catch (_: Throwable) {
                // the peer reset the connection, or the socket failed: nothing left to protect the alert from
            }
        }

        /**
         * The context of the TLS session on [raw]: [context], but a job of its own where that has the job of the TCP socket.
         * That job fails with the transport, and a session that is its child would end with it at once, with the plaintext
         * the application has not read yet ([endAfterInput] ends it instead). A cancellation ends the session as a parent's
         * does; the job's normal end ends it as its failure does. Internal for the tests.
         */
        @OptIn(InternalCoroutinesApi::class)
        internal fun sessionContext(
            raw: Socket,
            context: CoroutineContext,
        ): CoroutineContext {
            val job = context[Job] ?: return context
            if (job !== raw.socketContext) return context
            val own = Job()
            val link =
                job.invokeOnCompletion(onCancelling = true, invokeImmediately = true, handler = { c ->
                    if (c is CancellationException) own.cancel(c)
                })
            own.invokeOnCompletion { link.dispose() }
            return context + own
        }

        internal suspend fun start(
            raw: Socket,
            config: TlsConfig,
            context: CoroutineContext,
            opened: ByteReadChannel? = null,
            sessions: SessionCache? = null,
        ): TlsSocket {
            val ctx = raw.coroutineContext + context
            val session = sessionContext(raw, ctx)
            val rawIn = opened ?: raw.openDeliveringReadChannel()
            val rawOut = raw.openWriteChannel(autoFlush = true)
            val tls =
                try {
                    if (config.role ==
                        TlsRole.Client
                    ) {
                        if (sessions == null) {
                            TlsConnection.client(rawIn, rawOut, config, session)
                        } else {
                            TlsConnection.client(rawIn, rawOut, config, session, sessions)
                        }
                    } else {
                        TlsConnection.server(rawIn, rawOut, config, session)
                    }
                } catch (t: Throwable) {
                    try {
                        // the handshake has ended rawOut: closed behind an alert or close_notify, else cancelled with a
                        // TlsException, which the write loop of an engine's own socket (connectTcp, bindTcp) answers with a
                        // reset. The writer of a ktor-network socket under Socket.tls may send a FIN then as well: its API
                        // offers no reset.
                        // What was sent is protected from what the peer still sends, also when the deadline passed over this
                        // side's own work (a verdict, a store, a completed handshake's peer sending its request already). Not
                        // after a deadline spent waiting for the peer (a silent one has nothing in flight), nor when the
                        // caller or the context was cancelled (a stop, the caller's own deadline), nor when nothing could be
                        // sent: the output has failed then, and the socket resets
                        val stopped = t is CancellationException || session[Job]?.isActive == false
                        if (!stopped && !t.isSilentPeerTimeout && rawOut.closedCause == null) {
                            rawIn.lingerAfterAlert(if (config.role == TlsRole.Client) CLIENT_ALERT_LINGER else ALERT_LINGER)
                        }
                    } catch (_: CancellationException) {
                        // cancelled while lingering (a stop, the caller's deadline): the handshake's failure stays the one thrown
                    } finally {
                        raw.close()
                    }
                    throw t
                }
            return TlsSocket(raw, rawIn, rawOut, tls, ctx, server = config.role == TlsRole.Server).also {
                if (config.role == TlsRole.Client) it.closeTimeout = CLOSE_TIMEOUT
            }
        }
    }
}
