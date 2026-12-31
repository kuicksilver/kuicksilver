// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
@file:OptIn(ExperimentalKuicksilverApi::class, InternalKuicksilverApi::class, ExperimentalAtomicApi::class)

package io.kuicksilver.interop

import io.kuicksilver.annotations.DelicateKuicksilverApi
import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.http3.Http3Connection
import io.kuicksilver.http3.Http3Endpoint
import io.kuicksilver.http3.Http3Headers
import io.kuicksilver.http3.Http3ServerRequest
import io.kuicksilver.http3.Http3Settings
import io.kuicksilver.http3.WebTransportSession
import io.kuicksilver.http3.acceptWebTransport
import io.kuicksilver.http3.awaitWebTransportExchangeEnd
import io.kuicksilver.http3.http3Request
import io.kuicksilver.http3.http3Settings
import io.kuicksilver.http3.webTransport
import io.kuicksilver.quic.Initiator
import io.kuicksilver.quic.QlogSink
import io.kuicksilver.quic.QuicConfig
import io.kuicksilver.quic.QuicEndpointConfig
import io.kuicksilver.quic.QuicException
import io.kuicksilver.quic.QuicServerConfig
import io.kuicksilver.quic.quicConfig
import io.kuicksilver.quic.resolveAddressOrNull
import io.kuicksilver.tls.TlsIdentity
import io.kuicksilver.tls.TlsRole
import io.kuicksilver.tls.TrustConfig
import io.kuicksilver.tls.keylogFile
import io.kuicksilver.tls.tlsConfig
import io.ktor.network.sockets.InetSocketAddress
import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.supervisorScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.io.Buffer
import kotlinx.io.IOException
import kotlinx.io.readByteArray
import kotlin.concurrent.atomics.AtomicInt
import kotlin.concurrent.atomics.ExperimentalAtomicApi
import kotlin.concurrent.atomics.incrementAndFetch
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/**
 * One case of the runner's `webtransport` suite as the endpoint of [Role] sees it (webtransport.md of the runner). Its names overlap the
 * QUIC suite's (`handshake`, `transfer`), so the suite is told by `PROTOCOLS`, the application protocols to offer or accept, which
 * only this suite sets ([protocols]). The side that asks for files gets the full name (`transfer-datagram-receive` on the client,
 * `transfer-datagram-send` on the server) and the other one `transfer`: it answers whatever is asked, in any way.
 */
internal class WebTransportCase private constructor(val handshake: Boolean, val requestBy: By?) {
    enum class Role { Server, Client }
    /** How files are asked for and sent. */
    enum class By { Unidirectional, Bidirectional, Datagram }

    companion object {
        /** The protocols of the suite, empty when the case is one of the QUIC suite: docker-compose.yml passes the variable empty there. */
        fun protocols(env: Map<String, String>): List<String> = words(env["PROTOCOLS"])
        fun words(value: String?): List<String> = (value ?: "").split(Regex("\\s+")).filter { it.isNotEmpty() }
        /** The case called [name] on the side of [role]; null for one that side has not (exit 127). */
        fun of(name: String, role: Role): WebTransportCase? {
            if (name == "handshake") return WebTransportCase(true, null)
            if (name == "transfer") return WebTransportCase(false, null)
            val direction = if (role == Role.Client) "receive" else "send"
            return By.entries.firstOrNull { name == "transfer-${it.name.lowercase()}-$direction" }?.let { WebTransportCase(false, it) }
        }
        /** `<endpoint>/<file>` paths, or an endpoint alone, as the files to ask for per endpoint; null when one is no such path. */
        fun files(paths: List<String>): Map<String, List<String>>? {
            val out = LinkedHashMap<String, List<String>>()
            for (path in paths) {
                val parts = path.trim('/').split('/')
                if (parts.size > 2 || !parts.all(::isName)) { Files.log("not an <endpoint>/<file> path: $path"); return null }
                out[parts[0]] = (out[parts[0]] ?: emptyList()) + parts.drop(1)
            }
            return out
        }
        /** One component of a path, never `.` or `..`: what the peer names is looked up under our folders. */
        fun isName(s: String): Boolean = Regex("[A-Za-z0-9._-]+").matches(s) && s.any { it != '.' }

        val settings: Http3Settings = http3Settings { enableConnectProtocol = true; webTransport { enabled = true } }
        val quic: QuicConfig get() = quicConfig { handshakeTimeout = 30.seconds; datagrams { receiveQueue = DATAGRAMS_AT_ONCE } }
        /** The runner asks for 200 files; some peers send all requests in one burst, which may be here before the session is handed out. */
        const val DATAGRAMS_AT_ONCE = 256
        const val PROTOCOL_FILE = "negotiated_protocol.txt"
    }
}

/**
 * The files of one session, either side: answers the peer's requests from [www] (`<www>/<endpoint>/`) and fetches [wanted] into
 * [downloads], all at once. A request is `GET <file>`: on a bidirectional stream the content comes back on it; on a unidirectional one,
 * or in a datagram, `PUSH <file>\n` and the content do, on a stream of the answering side or in one datagram. The files are asked for
 * [by] one of the three, and an answer that comes another way fails its file: the runner compares the files only.
 */
internal class WebTransportFiles(private val session: WebTransportSession, private val www: String, private val downloads: String, wanted: List<String>, private val by: WebTransportCase.By? = null) {
    private val pushes: Map<String, CompletableDeferred<Unit>> = wanted.associateWith { CompletableDeferred() }
    private val sentAgain = AtomicInt(0)
    private val answered = AtomicInt(0)
    private val cameAgain = AtomicInt(0)

    /** Fetches the wanted files while the peer's requests are answered; true when all of them were written. */
    suspend fun fetch(): Boolean = try { fetchAll(checkNotNull(by)) } finally { if (by == WebTransportCase.By.Datagram) Files.log(datagramNote(pushes.size, sentAgain.load(), "sent")) }
    private suspend fun fetchAll(by: WebTransportCase.By): Boolean = supervisorScope {
        serveIn(this)
        // a session that ends early ends the waits for its pushes
        val watch = launch { val end = session.closed.await(); pushes.values.forEach { it.completeExceptionally(IOException("the session ended: $end")) } }
        val inFlight = Semaphore(DATAGRAMS_IN_FLIGHT)
        val ok = pushes.keys.map { file -> async { attempt("GET $file") { when (by) {
            WebTransportCase.By.Bidirectional -> { val st = session.openBidi(); st.output.writeFully(get(file)); st.output.flushAndClose(); store(file, readAll(st.input, MAX_FILE)) }
            WebTransportCase.By.Unidirectional -> { val st = session.openUni(); st.output.writeFully(get(file)); st.output.flushAndClose(); pushes.getValue(file).await() }
            // either datagram may be lost, so an unanswered request is sent again; only so many at a time, for the simulator's queue of 25 packets
            WebTransportCase.By.Datagram -> inFlight.withPermit {
                session.sendDatagram(get(file))
                while (withTimeoutOrNull(DATAGRAM_REPEAT) { pushes.getValue(file).await() } == null) { sentAgain.incrementAndFetch(); session.sendDatagram(get(file)) }
            }
        } } } }.awaitAll().all { it }
        watch.cancel(); coroutineContext.cancelChildren()
        ok
    }

    /** Answers the peer's requests until the session ends. */
    suspend fun serve() = try { supervisorScope { serveIn(this); session.closed.await(); coroutineContext.cancelChildren() } }
        finally { if (answered.load() > 0) Files.log(datagramNote(answered.load(), cameAgain.load(), "came")) }

    private fun serveIn(scope: CoroutineScope) {
        scope.launch { untilTheEnd { val st = session.acceptBidi(); scope.launch { attempt("a request on stream ${st.streamId}") {
            val request = try { readAll(st.input, MAX_REQUEST) } catch (e: IOException) { st.reset(1); throw e }
            val content = requested(request)?.second
            if (content == null) st.reset(1) else { st.output.writeFully(content); st.output.flushAndClose() }
        } } } }
        scope.launch { untilTheEnd { val st = session.acceptUni(); scope.launch { attempt("stream ${st.streamId}") {
            val message = readAll(st.input, MAX_FILE)
            if (!pushed(message, WebTransportCase.By.Unidirectional)) requested(message)?.let { (file, content) -> val out = session.openUni().output; out.writeFully(push(file, content)); out.flushAndClose() }
        } } } }
        // read without a pause: the session keeps the newest DATAGRAMS_AT_ONCE only
        val seen = HashSet<String>()   // of this one coroutine
        scope.launch { untilTheEnd { val message = session.receiveDatagram(); countRequest(message, seen); scope.launch { attempt("a datagram") {
            if (!pushed(message, WebTransportCase.By.Datagram)) requested(message)?.let { (file, content) -> session.sendDatagram(push(file, content)) }
        } } } }
    }

    /** A request that comes again is one the peer had no answer to: the request, or our answer, was lost. */
    private fun countRequest(message: ByteArray, seen: HashSet<String>) {
        val text = if (message.size <= MAX_REQUEST) message.decodeToString() else return
        if (!text.startsWith("GET ")) return
        if (seen.add(text)) answered.incrementAndFetch() else cameAgain.incrementAndFetch()
    }

    /** The file a `GET` asks for and its content; null, logged, for anything else and for a file that is not there. */
    private fun requested(message: ByteArray): Pair<String, ByteArray>? {
        val text = if (message.size <= MAX_REQUEST) message.decodeToString() else ""
        val file = text.removePrefix("GET ").trim()
        val content = if (text.startsWith("GET ") && WebTransportCase.isName(file)) Files.read("$www/$file") else null
        if (content == null) { Files.log("no file for the request '${text.take(100)}' (${message.size} bytes)"); return null }
        return file to content
    }

    /** Stores what a `PUSH` that came [via] a stream or a datagram brings, when it was asked for that way and is not there yet; false when [message] is no `PUSH`. */
    private fun pushed(message: ByteArray, via: WebTransportCase.By): Boolean {
        if (message.size < PUSH.size || !message.copyOf(PUSH.size).contentEquals(PUSH)) return false
        val end = message.indexOf('\n'.code.toByte())
        val file = if (end < 0) "" else message.decodeToString(PUSH.size, end).trim()
        val waiting = pushes[file]
        if (waiting == null) { Files.log("a push nobody asked for: '${file.take(100)}'"); return true }
        if (via != by) { Files.log("the answer for '$file', asked for by $by, came by $via"); waiting.completeExceptionally(IOException("answered by $via, not by $by")); return true }
        if (!waiting.isCompleted) { store(file, message.copyOfRange(end + 1, message.size)); waiting.complete(Unit) }
        return true
    }
    private fun store(file: String, content: ByteArray) = Files.write("$downloads/$file", content)
    private fun get(file: String) = "GET $file".encodeToByteArray()
    private fun push(file: String, content: ByteArray) = PUSH + "$file\n".encodeToByteArray() + content
    private suspend fun readAll(input: ByteReadChannel, limit: Int): ByteArray {
        val out = Buffer(); val buf = ByteArray(65536)
        while (true) {
            val n = input.readAvailable(buf, 0, buf.size); if (n < 0) break
            if (out.size + n > limit) { val e = IOException("more than $limit bytes on a stream"); input.cancel(e); throw e }
            out.write(buf, 0, n)
        }
        input.closedCause?.let { throw it }
        return out.readByteArray()
    }
    private suspend fun attempt(what: String, block: suspend () -> Unit): Boolean =
        try { block(); true } catch (e: CancellationException) { throw e } catch (e: Exception) { Files.log("$what: $e"); false }
    private suspend fun untilTheEnd(next: suspend () -> Unit) { try { while (true) next() } catch (_: IOException) { } }

    companion object {
        /** What run-with-notes.py takes from the container's output for the interop table: how many files were asked for by datagram and how many requests more it took. */
        fun datagramNote(files: Int, again: Int, how: String): String = "datagram requests: $files files, $again $how again"
        private val PUSH = "PUSH ".encodeToByteArray()
        private const val MAX_REQUEST = 1024
        /** Of a stream that carries a file; the runner's largest is 2 MiB. */
        const val MAX_FILE = 16 shl 20
        private const val DATAGRAMS_IN_FLIGHT = 16
        private val DATAGRAM_REPEAT = 500.milliseconds
    }
}

/**
 * The suite's server: sessions on any path, whose first component names the endpoint, over one HTTP/3 endpoint (`0.0.0.0` takes both
 * families). [finished] completes once each endpoint of the requests had its session, every file asked for there arrived and the session is
 * closed; the process may end then, and else serves until it is stopped.
 */
internal class WebTransportInteropServer private constructor(private val endpoint: Http3Endpoint, private val case: WebTransportCase, private val protocols: List<String>, private val requests: Map<String, List<String>>, private val www: String, private val downloads: String) : InteropServer {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val accepted = AtomicInt(0)
    private val ended: Map<String, CompletableDeferred<Unit>> = requests.keys.associateWith { CompletableDeferred() }
    private val done = CompletableDeferred<Unit>()
    val port: Int get() = endpoint.localAddress.port
    val connectionsAccepted: Int get() = accepted.load()
    val finished: Deferred<Unit> get() = done

    private fun run() {
        // by endpoint, not by session: a second session for one endpoint does not stand for another's
        if (case.requestBy != null && ended.isNotEmpty()) scope.launch { ended.values.awaitAll(); done.complete(Unit) }
        scope.launch { while (true) { val c = endpoint.accept(); accepted.incrementAndFetch(); launch { serve(c) } } }
    }
    private suspend fun serve(c: Http3Connection) {
        try { while (true) { val r = c.acceptRequest(); scope.launch { try { session(r) } catch (e: IOException) { Files.log("session ${r.path}: $e") } } } } catch (_: IOException) { }
    }
    private suspend fun session(r: Http3ServerRequest) {
        val name = (r.path ?: "").substringBefore('?').trim('/').substringBefore('/')
        if (!r.isWebTransport || !WebTransportCase.isName(name)) { r.respond(404, Http3Headers.of("content-length" to "0")).finish(); return }
        // the client's first protocol that is one of ours; written before the client can see the answer, and so end the case
        val protocol = r.availableProtocols.firstOrNull { it in protocols }
        if (case.handshake) Files.write("$downloads/${WebTransportCase.PROTOCOL_FILE}", (protocol ?: "").encodeToByteArray())
        val session = r.acceptWebTransport(protocol = protocol)
        val wanted = requests[name].orEmpty()
        val files = WebTransportFiles(session, "$www/$name", "$downloads/$name", wanted, case.requestBy)
        if (case.requestBy == null || wanted.isEmpty()) { files.serve(); ended[name]?.complete(Unit); return }
        if (files.fetch()) { session.close(); ended.getValue(name).complete(Unit) } else session.close(1, "not every file arrived")
    }
    override fun close() { scope.cancel(); endpoint.close() }
    override suspend fun closeAndJoin() { scope.cancel(); endpoint.closeAndJoin() }

    companion object {
        /** [requests]: `<endpoint>/<file>` paths to ask the client for; null when they are none ([WebTransportCase.files]). */
        @OptIn(DelicateKuicksilverApi::class)
        suspend fun start(identity: TlsIdentity, port: Int, case: WebTransportCase, protocols: List<String>, requests: List<String>, www: String, downloads: String, host: String = "0.0.0.0", qlog: QlogSink? = null, keylog: String? = null): WebTransportInteropServer? {
            val files = WebTransportCase.files(requests) ?: return null
            val tls = tlsConfig(TlsRole.Server) { alpn = listOf(Http3Endpoint.H3); this.identity = identity; keylog?.let { this.keylog = keylogFile(it) } }
            val config = QuicEndpointConfig.Builder().apply { server = QuicServerConfig.Builder(tls).apply { quic = WebTransportCase.quic }.build(); observability { this.qlog = qlog } }.build()
            return WebTransportInteropServer(Http3Endpoint.bind(InetSocketAddress(host, port), config, WebTransportCase.settings), case, protocols, files, www, downloads).also { it.run() }
        }
    }
}

/** The suite's client: one connection, a session for each endpoint among the requests, all at once. */
@OptIn(DelicateKuicksilverApi::class)
internal object WebTransportInteropClient {
    /** The runner's own limit for a case. */
    private val CASE_LIMIT = 60.seconds

    /** True when the case's part of this side is done; every failure of the peer or the network is logged and false. */
    suspend fun run(case: WebTransportCase, protocols: List<String>, requests: List<String>, www: String, downloads: String, trust: TrustConfig, keylog: String?, qlog: QlogSink?): Boolean {
        val urls = requests.map(Url::parse); val first = urls.firstOrNull() ?: return false
        val files = WebTransportCase.files(urls.map { it.path }) ?: return false
        val tls = tlsConfig(TlsRole.Client) { alpn = listOf(Http3Endpoint.H3); serverName = first.host.takeUnless { it.contains(':') }; this.trust = trust; keylog?.let { this.keylog = keylogFile(it) } }
        val remote = InetSocketAddress(first.host, first.port); val authority = if (first.host.contains(':')) "[${first.host}]:${first.port}" else "${first.host}:${first.port}"
        val endpoint = Http3Endpoint.bind(clientLocalAddress(remote.resolveAddressOrNull()), QuicEndpointConfig.Builder().apply { observability { this.qlog = qlog } }.build())
        try {
            return withTimeoutOrNull(CASE_LIMIT) {
                val conn = endpoint.connect(remote, tls, WebTransportCase.quic, WebTransportCase.settings)
                val ok = coroutineScope { files.map { (name, wanted) -> async { session(conn.webTransport(http3Request("CONNECT", authority, "/$name"), protocols), case, wanted, "$www/$name", "$downloads/$name", downloads) } }.awaitAll().all { it } }
                conn.close(); ok
            } ?: false.also { Files.log("not done within $CASE_LIMIT") }
        } catch (e: IOException) { Files.log("failed: $e"); return false } finally {
            // as H3InteropClient: the qlog traces are written once the endpoint closed
            withContext(NonCancellable) { withTimeoutOrNull(STOP_GRACE) { endpoint.closeAndJoin() } ?: Files.log("the endpoint did not close within $STOP_GRACE") }
        }
    }
    private suspend fun session(session: WebTransportSession, case: WebTransportCase, wanted: List<String>, www: String, downloads: String, root: String): Boolean {
        val files = WebTransportFiles(session, www, downloads, wanted, case.requestBy)
        if (case.handshake) Files.write("$root/${WebTransportCase.PROTOCOL_FILE}", (session.protocol ?: "").encodeToByteArray())
        else if (case.requestBy == null) { files.serve(); return endedByThePeer(session) }
        val ok = if (case.requestBy == null) session.protocol != null else files.fetch()
        session.close(); withTimeoutOrNull(STOP_GRACE) { awaitWebTransportExchangeEnd(session) }
        return ok
    }
    /** The server asked for what it wanted and left: it closed the session, or the connection with it (its process may just end). */
    private suspend fun endedByThePeer(session: WebTransportSession): Boolean {
        val end = session.closed.await(); val cause = end.cause ?: return end.code == 0L
        val clean = when (val lost = Interop.connectionLost(cause)) {
            is QuicException.ConnectionLost.ApplicationClosed -> lost.initiator == Initiator.Peer && (lost.code == 0L || lost.code == 0x100L)
            is QuicException.ConnectionLost.TransportClosed -> lost.initiator == Initiator.Peer && lost.code == 0L
            else -> false
        }
        if (!clean) Files.log("the session ended: $end")
        return clean
    }
}
