# QUIC testing, errors, shutdown and qlog

Part of [QUIC with Kuicksilver](quic.md).

## Testing your application

The endpoint's socket is a hook: `quicEndpointConfig { runtime { io } }` takes any `DatagramIo`, so a test can run the
whole stack, OpenSSL TLS included, over a network of its own instead of real UDP. The library's own tests do so with
`io.kuicksilver.testing.MemoryNetwork`, shown below. Its module, `kuicksilver-testing`, is **not published**: it lives
in the repository for the library's tests and samples, and an application cannot depend on it from Maven Central (a
`DatagramIo` of your own, or a copy of `MemoryNetwork` under its Apache 2.0 license, takes its place).

`MemoryNetwork` is a UDP network in memory: every `open(address)`
binds a `DatagramIo` there, and a datagram reaches the socket bound to its destination or vanishes. Give it to endpoints
through `QuicEndpointConfig.io` and the whole stack runs unchanged, OpenSSL TLS included, on every platform and without
ports. `cut(address)` makes an address go dark (and `restore` brings it back), `mtu` drops larger datagrams, `dropped`
counts what vanished; it is safe to share between endpoint loops on different threads. Like a UDP socket, each socket
holds at most `receiveBuffer` unread datagrams (256 by default) and drops what arrives on top, a datagram larger than the
receiver's slot is dropped rather than truncated, and `open` on port 0 binds a free ephemeral port (49152 and up) unless
`assignEphemeralPorts = false`. A socket on `0.0.0.0` or `::` takes its port at every address without a socket of its own and
answers from the address reached, as real ones do; to connect to it, name any address (`10.0.0.2`, `127.0.0.1`), not
`0.0.0.0`. Sockets behave as plain ones: no ECN marks, one datagram per receive. `open(address, capabilities)`
(experimental) gives one that carries ECN marks, takes several datagrams per receive or has path MTU discovery on.

```kotlin
val network = MemoryNetwork()
val wifi = InetSocketAddress("10.0.0.1", 50000)
val server = QuicEndpoint.bind(InetSocketAddress("10.0.0.2", 443), quicEndpointConfig { this.server = serverConfig; runtime { io = { network.open(it) } } })
val client = QuicEndpoint.bind(wifi, quicEndpointConfig { runtime { io = { network.open(it) } } })
val connection = client.connect(server.localAddress, quicClientConfig(tlsClientConfig))
val accepted = server.accept()
echo(connection, accepted, 1024)                                       // ... the application talks
network.cut(wifi)                                                      // the Wi-Fi goes dark
connection.migrate(network.open(InetSocketAddress("10.0.0.3", 50000)))   // and the client moves to LTE
```

`samples/realtime-telemetry` is a complete application built this way: its common tests run over `MemoryNetwork`,
its JVM and macOS tests over real UDP.

## Lifecycle and errors

A connection ends exactly once, and `closed` completes with the reason: `ApplicationClosed` (ours or the peer's
`close(code)`), `TransportClosed` (a protocol error, a TLS alert as `0x0100 + alert`), `Timeout`, `StatelessReset`,
`NoViablePath`, `VersionNegotiation`, `ZeroRttRejected`, `ServerConnectionIdChanged` (experimental; an msquic server's
provisional connection ID, [troubleshooting](troubleshooting-connections.md#msquic-servers-and-a-large-clienthello)) or `Internal`.
From then on everything that waits on the connection fails with that
same reason (on the JVM a copy may carry the receiving stack): `openBidi`, `acceptStream`, `sendDatagram`, `keyUpdate`, `addPath`, `migrate`, `QuicPath.probe`, `exportKeyingMaterial`, the stream
channels (a writer waiting for send-buffer room gets `ClosedWriteChannelException` with it as the cause) and the
`datagrams` flow, which throws it even after a local `close`; `incomingStreams()` completes instead. `trySendDatagram`
throws it too rather than answering `QueueFull`, so a caller retrying on `QueueFull` cannot spin on a dead connection.
Cancelling your own coroutine is never turned into a `QuicException`; a cancelled `connect` closes the connection it
started (CONNECTION_CLOSE, then the closing period). After `QuicEndpoint.close()`, `accept()` throws `EndpointClosing`
even for connections that had completed their handshake and were still waiting in the accept queue.

`close(code, reason)` suspends until the CONNECTION_CLOSE is sent; `close()` from `AutoCloseable` sends code 0 without
waiting. `QuicEndpoint.close()` is asynchronous too: it closes every connection and the socket on the loop after it
returns, and `connect`/`accept` throw `EndpointClosing` from then on. `pathEvents` is a hot flow without replay, so start
collecting it before `migrate` or `probe`. `stats` can be read from any thread; it is a snapshot whose fields are read
without a lock.

A quiet connection shows nothing of a path that stopped carrying packets: with nothing in flight no probe timeout fires
(RFC 9002 section 6.2) until the idle timeout ends it. `ping()` (experimental) sends one PING to test the path (RFC 9000
section 10.1.2): a live peer acknowledges it, and on a dead path it leads to probe timeouts that `stats.ptoCount` counts.
It answers false before the handshake completed (the handshake's own probes test the path then) and once the connection
is closing. `stats.idleTimeout` (experimental) is the idle timeout in force, the smaller of both sides' once the peer's
transport parameters arrived: a PING at least every half of it keeps the connection open. The Ktor client's stall detection uses it ([Stalled HTTP/3 connections](client-http3.md#stalled-http3-connections));
`QuicConfig.keepAlive` sends PINGs on a timer instead.

## Observability

Everything below is experimental (`@ExperimentalKuicksilverApi`) except `QuicConnection.stats`, `QuicEndpoint.stats` with
the first `EndpointStats` counters (`initialsDropped` to `connectionsCreated`) and `DirectoryQlogSink`, which are stable
([stability](stability.md)). None of it costs anything per packet unless you turn it on: the counters are plain fields of the endpoint loop, and the logger and the listener are called per connection
event, not per datagram.

**Counters.** `QuicEndpoint.stats` is an `EndpointStats` snapshot summed over every loop, cheap enough to scrape every
few seconds from any thread (fields are read without a lock and may lag the loop by a few events):

| Group | Fields |
|---|---|
| Connections | `connectionsActive`, `connectionsCreated`, `connectionsAccepted` (handed to `accept()`) |
| Refusals | `connectionsRefusedAcceptQueue`, `connectionsRefusedAdmission` (policy `Drop`/`Close`), `connectionsRefusedLimits` (`maxConnections`, `maxConnectionsPerIp`), `connectionsRefusedShutdown`, `connectionsRefusedUnreported` (refusals over the listener's budget, see below) |
| Handshakes | `handshakesCompleted`, `handshakesFailedTimeout`, `handshakesFailedTls` (a TLS alert either way), `handshakesFailedOther` |
| 0-RTT | `zeroRttOffered`, `zeroRttAccepted`, `zeroRttRejected` |
| Datagrams | `datagramsReceived`, `datagramsSent`, `datagramsDroppedSocket`, `datagramsDroppedQueue`, `datagramsDroppedUndecryptable`, `datagramsDroppedStateless` |
| Stateless work | `initialsDropped` (new Initials discarded: a full Initial queue, reflective source ports, admission `Drop`, a connection that could not be set up), `retriesSent`, `invalidTokens`, `versionNegotiations`, `statelessResets`, `statelessRateLimited` |
| Address tokens | `newTokensIssued`, `newTokensAccepted`, `newTokensRejected` (NEW_TOKEN; see [Admission and endpoint limits](quic-servers.md#admission-and-endpoint-limits)) |
| Paths | `pathValidations`, `pathValidationFailures` |
| Failures the endpoint took itself | `uncaughtFailures` (a task of the endpoint, or a completion handler or body channel of the application), `sendFailures`, `listenerFailures`, `admissionContractViolations` |

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val stats = server.stats
println("${stats.connectionsActive} live, ${stats.handshakesCompleted} handshakes, ${stats.connectionsRefusedAcceptQueue} refused")
```

`QuicConnection.stats` has the per-connection view (RTT, congestion window, losses, path MTU).

**Logger.** `quicEndpointConfig { observability { logger } }` takes a `KuicksilverLogger`: two methods, `isEnabled(level)`
and `log(level, message, cause)`, so bridging it to a logging framework of your own is a few lines. The default,
`KuicksilverLogger.Default`, is the platform's logger at `Warn` (since 0.3.0; before, standard error): SLF4J on the JVM
(logger `io.kuicksilver`; standard error when no SLF4J provider is on the classpath), Logcat on Android (tag
`Kuicksilver`), `NSLog` on Apple platforms, standard error on Linux and Windows. `KuicksilverLogger.platform(level)` is
the same logger at another threshold, `KuicksilverLogger.Stderr` and `KuicksilverLogger.stderr(level)` write to standard
error, and `KuicksilverLogger.None` drops everything. `Debug` logs each connection's lifecycle (opened, handshake complete, path change, 0-RTT outcome,
close with its reason), `Info` the endpoint's (shutting down, closing), `Warn` degradations (a fallback to the portable
socket, a failing listener or qlog sink), `Error` a loop that died. A logger that throws is ignored and counted in
`listenerFailures`. A line is built only when its level is enabled. The library never
logs secrets: keys, traffic secrets, session tickets, Retry and address-validation tokens and reset tokens stay out of
every level; connection IDs and addresses are logged.

**Connection listener.** `observability { connectionListener }` (experimental) takes a `ConnectionListener` whose callbacks report
`onOpened`, `onHandshakeCompleted`, `onZeroRtt` (accepted or rejected), `onPathChanged` and `onClosed` with the
`ConnectionLost` reason: who closed (`initiator`), the code and, for a transport error, the frame type. They run on the
loop that owns the connection, in order, exactly once each for opened and closed, so they must not block; an exception
out of one, a `CancellationException` included, is logged and counted in `listenerFailures`, and the connection goes on. `ConnectionInfo.id` is the original destination connection ID in
hex, the same name the connection's qlog trace has.

**Refusals** (0.3.0). A server endpoint also reports the clients it turns away before they become connections:
`onRefused(remote, reason)` with a `RefusalReason`, one per final decision of the admission path, `InvalidToken`,
`ShuttingDown`, `ConnectionLimit`, `PerIpLimit`, `AcceptQueueFull` and `AdmissionPolicy` (the policy's `Drop` or
`Close`). A Retry or a Version Negotiation packet asks the client to come back and is only counted (`retriesSent`,
`versionNegotiations`). `remote` is the address the datagram claims, not a validated one, so do not block an address on
it alone. Peers trigger these, so each loop reports at most `ConnectionListener.MAX_REFUSALS_REPORTED_PER_SECOND` (64) a
second and counts the rest in `EndpointStats.connectionsRefusedUnreported`; recording one allocates nothing, and nothing
is recorded without a listener. The calls come after the receive batch that caused them; reports still waiting when the
loop ends are dropped. What the client is sent is the same with or without a listener. The Ktor server turns them into `connectionRefused` events with `HTTP_3_0`.

**Paths and connection IDs** (0.3.0). `ConnectionInfo.paths` lists the connection's paths, the active one first, each a
`PathInfo`: its `id`, `localAddress` and `remoteAddress`, validation `state`, whether it is `active`, and the connection
IDs on it with their sequence numbers (RFC 9000 section 5.1): `localConnectionId`, ours, as the peer's packets on the
path carry it, and `remoteConnectionId`, the peer's, which our packets carry. `ConnectionInfo.pathChanges` counts the
moves to another path so far (the difference of two readings counts the moves between them). The list is there from
the connection's creation, before `onOpened`, with the handshake's IDs: a client sends to the random ID it chose
(`remoteConnectionIdSequence` -1) until the server's first Initial gives the server's own, and shows its handshake ID
(sequence 0) until the server's first 1-RTT packet shows which of its IDs the server uses. The list is built on the
loop only when something on it changed — an ID rotated (by us every 10 000 packets, by the peer as it likes), a path
was added, validated, failed, closed or became active, an address changed — and published as a whole, so reading it
from any thread costs nothing and never sees half a change; after the connection closed it keeps the last one. The
listener's `onPathsUpdated(connection, paths)` hears each new list (never before `onOpened`), and
`QuicConnection.info` is the same `ConnectionInfo` for code that holds the connection rather than a listener callback.
Connection IDs are linkable identifiers: anyone who sees one on the network can tie the packets that carry it to one
connection, which is why a migration takes new ones (RFC 9000 section 9.5). Showing them in your own app is fine;
sending them anywhere else (analytics, crash reports, a server) links the user's networks to each other. The library
never logs these IDs, and `PathInfo.toString()` leaves them out.

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val observed = quicEndpointConfig {
    this.server = quicServerConfig(tlsServerConfig)
    observability { logger = KuicksilverLogger.stderr(LogLevel.Info) }
    observability { connectionListener = object : ConnectionListener {
        override fun onClosed(connection: ConnectionInfo, reason: QuicException.ConnectionLost) {
            println("${connection.id} ${connection.remoteAddress}: ${reason.message}")
        }
    } }
}
```

## Graceful shutdown

`QuicEndpoint.shutdown(grace)` takes an endpoint out of service without cutting connections short. From the call on, a
new client's Initial is refused at once with a stateless CONNECTION_CLOSE carrying CONNECTION_REFUSED (the refusal of a
full accept queue, under the same rate limits; counted in `connectionsRefusedShutdown`) and `connect` throws
`EndpointClosing`; handshakes already in flight go on and still reach `accept()`. The live connections get `grace` to
finish; QUIC itself has no "go away" signal, so tell your peers through your application protocol (HTTP/3 has GOAWAY:
`Http3Endpoint.shutdown` and the Kuicksilver Ktor server's `stop(gracePeriod, timeout)` send it). Once the last
connection has closed, or at the deadline, whatever is left is closed with an application CONNECTION_CLOSE (`code`, 0 by
default) and the endpoint closes; `shutdown` returns when the socket is released, like `closeAndJoin`. Calling it again,
or `close()`, ends the grace period at once.

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
server.shutdown(grace = 30.seconds)
```

## qlog

`DirectoryQlogSink` writes one JSON-SEQ file per connection (schema `draft-ietf-quic-qlog-main-schema`/`quic-events`
0.3; an HTTP/3 connection adds its own events, [HTTP/3: qlog](http3.md#qlog)), named `<odcid>_<client|server>_<random>.sqlog` after the connection's original destination CID. On a server the
client chooses that CID, so the sink treats the name as hostile: the directory is created owner-only (0700) when missing
and refused when it is a symbolic link, belongs to another user, or is writable by group or others without the sticky
bit (keep it out of `/tmp`); every file is created exclusively and never through a link, and the random suffix gives a
client that reuses a CID a file of its own. qlog on a public server is a disk-exhaustion surface, so the sink has two
ceilings besides the fixed 64 MiB per connection ([fixed limits](configuration-low-level.md#fixed-limits)): at most `maxOpenTraces` traces open at once (256) and
`maxTotalBytes` written over its lifetime (1 GiB); beyond them connections are not traced
(`DirectoryQlogSink(dir, maxOpenTraces, maxTotalBytes)`, *experimental*). HTTP header and trailer values are
redacted in the trace unless the sink sets `logHeaderValues` (the constructor's fourth parameter, *experimental*). The
sink belongs to the endpoint, `quicEndpointConfig { observability { qlog } }`, and traces each of its connections, client
and server alike (since 0.3.0 a connection has no sink of its own: the sink gets each connection's ID and can keep
them apart).

```kotlin
val qlogDir = "/var/log/kuicksilver/qlog"
val endpointWithQlog = quicEndpointConfig { observability { qlog = DirectoryQlogSink(qlogDir) } }
```

On Android, `qlogDirectory(context, name = "kuicksilver-qlog")` (experimental, 0.3.0, in `io.kuicksilver.quic.qlog`)
returns a `DirectoryQlogSink` for the directory `name` in the app's cache directory. It creates the directory owner-only
(0700) at once and checks it like any other. The cache directory is private to the app, is not backed up, and is the
first thing the system clears when storage runs low. Pull the traces with `adb shell run-as <package> ls cache/kuicksilver-qlog`
(debuggable builds). The helper works in release builds too, since a trace holds no keys. Below API 26 it throws
`IllegalArgumentException`: without `java.nio.file` the directory cannot be checked, so qlog is refused there.

A sink is called on the endpoint loop, so a file sink on a slow disk would slow every connection of the loop. Wrap it in
`AsyncQlogSink`: the loop only queues records, and one writer on `Dispatchers.IO` (one thread at a time) opens, writes and
closes the files. Its queue holds `queueCapacity` records (8192) over all connections; a record that finds it full is
dropped and counted in `dropped`, so a stalled disk loses trace lines, never throughput. `sampleEvery = n` traces one
connection in n; `flush()` waits for what is queued and `close()` stops the writer after it. A trace is closed when its
connection's resources are released, at the latest by `QuicEndpoint.closeAndJoin()`; the Ktor client engine's
`client.engine.coroutineContext.job.join()` waits for that after `client.close()` ([Closing the
client](client.md#closing-the-client)), and the Ktor server's stop waits for it and for the `flush()` of an
`AsyncQlogSink`, so the traces are complete when a process ends on SIGTERM ([Graceful stop](server.md#graceful-stop)).

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val endpointWithAsyncQlog = quicEndpointConfig { observability { qlog = AsyncQlogSink(DirectoryQlogSink(qlogDir), sampleEvery = 10) } }
```

## The sans-IO core directly

`ConnectionCore` and `EndpointCore` have no coroutines and no sockets (ADR-0004), for a caller with its own event loop, such as
a real-time protocol with its own scheduler. `ConnectionCore` is one connection: `handleDatagram` feeds it a received
datagram, `poll` fills a `PacketBatch` with what it wants to send, `nextTimeoutOrNever`/`onTimeout` drive its one timer,
`nextEvent` drains application-visible events. `EndpointCore` holds many and routes datagrams to them; a server needs it.

The two loops below are complete, and a test runs them as they are over UDP. They leave four functions to you:

- `clock()`: a `TimeMark` of a monotonic clock, for example `TimeMark(System.nanoTime())`;
- `send(buffer, length, address)`: one datagram to your socket;
- `receiveOrWaitUntil(deadline)`: the next datagram (its `buffer`, `length` and sender `from`), or null once the deadline
  passed or something woke the loop (an `offLoop` result, or whatever cleared `running`);
- `offLoop(work) { answer }`: runs the suspending `work` on another thread, then wakes `receiveOrWaitUntil`, which runs `answer`
  with the `Result` on the thread of the loop. The core is not thread-safe: another thread of yours that wants to write hands
  its work over the same way.

A client that sends one request and reads the response, with `tls` from any `TrustConfig`, `Tofu` included:

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val core = ConnectionCore.client(quic, tls, KslQuicCrypto, remote, now = clock())
val out = PacketBatch(capacity = 16)
val request = "ping".encodeToByteArray()
val chunk = ByteArray(16 * 1024)
var response = ""
var stream = -1L   // the request's
val sendRequest = {
    stream = core.openStream(bidi = true)
    if (stream >= 0) core.writeStream(stream, request, 0, request.size, fin = true)   // may take fewer bytes: see StreamWritable below
}
try {
    while (core.state != ConnectionState.Closed) {
        // every call below can leave something to send: poll until nothing is left
        while (true) {
            val n = core.poll(out, clock())
            if (n == 0) break
            for (i in 0 until n) send(out.buffer(i), out.length(i), out.address(i)!!)
        }
        val datagram = receiveOrWaitUntil(core.nextTimeoutOrNever())
        if (datagram != null) core.handleDatagram(datagram.buffer, datagram.length, datagram.from, Ecn.NotEct, clock())
        // after a datagram too: a socket that always has one ready must not hold the timers back
        val now = clock()
        if (core.nextTimeoutOrNever() <= now) core.onTimeout(now)
        while (true) {
            when (val event = core.nextEvent() ?: break) {
                is ConnectionEvent.VerifyRequested ->
                    offLoop({ event.session.verifyPeer(event.chain) }) { verdict ->
                        core.resumeVerify(verdict.getOrElse { VerifyResult.Rejected(VerifyReason.Custom("verifier failed")) }, clock())
                    }
                // TrustConfig.Tofu, a server met for the first time: its key is stored before the connection is used
                is ConnectionEvent.TrustCommitRequested ->
                    offLoop({ event.session.commitTrust() }) { stored -> core.resumeTrustCommit(stored.exceptionOrNull(), clock()) }
                is ConnectionEvent.HandshakeCompleted -> {
                    sendRequest()
                }
                // openStream gave -1: the server's stream limit was reached, and now it allows more
                is ConnectionEvent.StreamsAvailable -> {
                    if (stream < 0) sendRequest()
                }
                is ConnectionEvent.StreamReadable -> {
                    if (event.id != stream) continue   // a stream the server opened is not the response
                    var n = core.readStream(event.id, chunk, 0, chunk.size)
                    while (n > 0) {
                        response += chunk.decodeToString(0, n)
                        n = core.readStream(event.id, chunk, 0, chunk.size)
                    }
                    if (n == -1) core.close(0, "done", clock())   // the state is Closed once the closing period ended, a timer
                }
                is ConnectionEvent.Closed -> println("response '$response', ended: ${event.reason.message}")
                else -> {}
            }
        }
    }
} finally {
    core.release()   // frees the TLS session and the keys, also when an exception left the loop early
    out.close()
}
```

A server that answers every request (a bidirectional stream, read to its end), and closes its connections once `running` is
false. It takes no new clients then, and what has not closed five seconds later is dropped:

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val endpoint = EndpointCore(quicEndpointConfig { server = quicServerConfig(tls) })
val out = PacketBatch(capacity = 16)
val chunk = ByteArray(16 * 1024)
val reply = "pong".encodeToByteArray()
val requests = HashMap<ConnectionCore, MutableSet<Long>>()   // the application's own state of each connection: requests being read
val finished = LinkedHashSet<Long>()   // the requests of one connection that were read to the end in this round
var stopAt = TimeMark.NEVER   // set when the server stops: the end of its patience with connections that have not closed
try {
    while (true) {
        if (!running && stopAt == TimeMark.NEVER) {
            stopAt = clock() + 5.seconds
            for (c in endpoint.connections()) {
                c.close(0, "server stops", clock())
                endpoint.markDirty(c)
            }
        }
        do {
            val n = endpoint.pollStateless(out)
            for (i in 0 until n) send(out.buffer(i), out.length(i), out.address(i)!!)
        } while (endpoint.hasStateless)
        // the list first, then clearDirty: a connection marked during the round is in the next one
        val dirty = endpoint.dirtyConnections
        endpoint.clearDirty()
        for (c in dirty) {
            finished.clear()
            try {
                while (true) {
                    when (val event = c.nextEvent() ?: break) {
                        // the bit 0x2 marks a unidirectional stream: read it, but there is no way to answer on it
                        is ConnectionEvent.StreamOpened -> {
                            if ((event.id and 0x2) == 0L) requests[c]?.add(event.id)
                        }
                        is ConnectionEvent.StreamReadable -> {
                            var n = c.readStream(event.id, chunk, 0, chunk.size)
                            while (n > 0) n = c.readStream(event.id, chunk, 0, chunk.size)
                            if (n == -1 && requests[c]?.remove(event.id) == true) finished += event.id   // the end, or a reset
                        }
                        // the client gave the request up
                        is ConnectionEvent.StreamReset -> {
                            requests[c]?.remove(event.id)
                            finished -= event.id
                        }
                        // the client wants no answer: writing to the stream would throw
                        is ConnectionEvent.StopSendingReceived -> {
                            requests[c]?.remove(event.id)
                            finished -= event.id
                        }
                        is ConnectionEvent.Closed -> {
                            finished.clear()
                        }
                        else -> {}
                    }
                }
                // after the last event: one of them may have taken a finished request back
                for (id in finished) c.writeStream(id, reply, 0, reply.size, fin = true)
            } catch (e: Exception) {
                c.close(1, "server error", clock())   // what fails for one connection ends that one, not the loop
            }
            while (true) {
                val n = c.poll(out, clock())
                if (n == 0) break
                for (i in 0 until n) send(out.buffer(i), out.length(i), out.address(i)!!)
            }
            if (c.state == ConnectionState.Closed) {
                requests.remove(c)
                endpoint.remove(c)   // releases it too
            }
        }
        // before the wait: the last connection may have gone in this round, and then nothing would end the wait
        if (stopAt != TimeMark.NEVER && (endpoint.connectionCount == 0 || clock() >= stopAt)) break
        // many connections: keep their deadlines in a heap instead of asking each one
        val deadline = minOf(stopAt, endpoint.connections().minOfOrNull { it.nextTimeoutOrNever() } ?: TimeMark.NEVER)
        val datagram = receiveOrWaitUntil(deadline)
        if (datagram != null) endpoint.handleDatagram(datagram.buffer, datagram.length, datagram.from, Ecn.NotEct, clock())
        if (stopAt == TimeMark.NEVER) endpoint.processPending(clock())   // makes the connections of new clients
        while (true) {
            val c = endpoint.nextAccepted() ?: break
            requests[c] = HashSet()
        }
        val now = clock()
        for (c in endpoint.connections()) {
            if (c.nextTimeoutOrNever() <= now) {
                c.onTimeout(now)
                endpoint.markDirty(c)
            }
        }
    }
} finally {
    endpoint.close()   // releases every connection it still holds, and its own keys
    out.close()
}
```

What such a loop has to keep to:

- **Answer what an event asks.** `VerifyRequested` (a server that asks for client certificates gets it too), `SniRequested` (a server
  with an `sniSelector`: `session.selectSni(event.clientHello)`, then `resumeSni`) and `TrustCommitRequested` hold the handshake until
  their `resume…` call; in a server, `markDirty` the connection after it. Unanswered, the connection ends with the handshake timeout.
- **Run due timers after every datagram**, not only when the wait timed out. Otherwise a sender that never pauses switches off
  loss detection, the handshake timeout and the idle timeout.
- **End every connection.** One that reached `Closed` freed its TLS session and its keys. To drop one earlier, call `release()`; the
  peer is told nothing then, so `close` and `poll` first where it should know. `EndpointCore.remove` and `EndpointCore.close` call it.
- **Write only where an answer can go.** A stream the client opened as unidirectional (`id and 0x2` is not 0) has no way back, and
  `StopSendingReceived` ends the sending side of a stream: `writeStream` throws for both. Serve after the last event of a round, and
  drop what you keep for a stream at `StreamReset` and `StopSendingReceived`, or a client can make it grow.
- **Keep the connections apart.** What your code throws while it serves one connection has to end that one (`close`), not the loop and
  all others with it.
- **Bound the stop.** Make no new connections once it began, look whether any is left before each wait, and give up at a deadline:
  a closing connection stays for three probe timeouts of its path. `EndpointCore.close` ends the rest.
- **Open streams from `HandshakeCompleted` on.** `openStream` and `writeStream` throw while `TrustCommitRequested` is unanswered, and
  only a `commitTrust()` that returned is an answer; one that threw can be called again.
- **Read events after every call until `nextEvent` returns null.** A `SessionTicket` belongs to you: store it or close it.
- **Leave `random` at its default**, OpenSSL's CSPRNG. Who can predict it knows the connection IDs.
- After the `Closed` event, `writeStream` and a `readStream` with nothing left to read throw `IllegalStateException`; before it, calls
  on an ended connection do nothing.

Stream events tell such a loop when to retry instead of polling: `StreamReadable` after new data, an end or a reset;
`StreamWritable` once acknowledgements free send-buffer room after `writeStream` took fewer bytes than offered, or once the
peer's `MAX_STREAM_DATA`/`MAX_DATA` gives credit to data that was waiting; `StreamsAvailable` once `MAX_STREAMS` raises a
limit that refused `openStream`; `StreamFinished` once a stream is done in both directions and retired.

`core` is reached through `QuicConnection.core` too (`@ExperimentalKuicksilverApi`), but it must only be touched from
the endpoint loop that owns it when the connection came from `QuicEndpoint`.

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
