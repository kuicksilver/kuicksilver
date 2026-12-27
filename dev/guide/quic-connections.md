# QUIC connections and streams

Part of [QUIC with Kuicksilver](quic.md).

## Binding an endpoint and connecting

A socket error inside the endpoint loop ends the endpoint: every connection fails with `ConnectionLost.Internal`,
`accept()` and `connect()` throw `EndpointClosing`. A send that the socket refuses (a packet filter answering EPERM, an
unreachable route) only loses that batch of datagrams; loss detection resends what mattered. `close()` closes the socket
first, waits for a receive that is still inside the socket call, and frees the packet buffers only then. On a closed
connection `trySendDatagram` throws the connection's `ConnectionLost` instead of answering `QueueFull`, and a write on a
stream the peer stopped with `STOP_SENDING` fails with `ClosedWriteChannelException` whose cause is
`StreamError.Stopped`, including `flushAndClose()`.

`QuicEndpoint.bind` starts one endpoint loop that drives every connection it owns (docs/architecture.md, `kuicksilver-quic`). A client-only endpoint
needs no `server` in its `QuicEndpointConfig`.

The endpoint's socket comes from `DatagramIo.open(local, prefer)`. On Linux and Android the default
(`IoPreference.Accelerated`) is the `ksl` socket: batches of up to 64 datagrams per syscall with UDP GSO and GRO,
ECN marks read and written per datagram, DF in probe mode for PMTUD, and `SO_REUSEPORT` for several loops on one
port. On macOS and iOS (JVM and Kotlin/Native) it is the same `ksl` socket without GSO and GRO, which Darwin lacks:
batches leave as one `sendmsg` per datagram, ECN marks and DF work as on Linux, and `SO_REUSEPORT` is not offered
(several loops share one socket there, [Several loops on one port](quic-servers.md#several-loops-on-one-port)).
On Linux, Android and Apple a wildcard address (`0.0.0.0` or `::`) gives a dual-stack socket, as NIO does: one socket
bound to `::` sends to and receives from IPv4 and IPv6 peers, and IPv4 peers appear as IPv4 addresses. A specific address
keeps its own family. On Windows (Kotlin/Native and the JVM) the `ksl` socket is Winsock: `WSASendMsg`/`WSARecvMsg`,
USO/URO and ECN where the Windows version grants them (`io.capabilities` tells), DF, an exclusive bind and no
`SO_REUSEPORT` (several loops share one socket); a wildcard address gives a dual-stack socket there too (on a host without IPv6,
`0.0.0.0` falls back to an IPv4 socket). That goes for a server's endpoint too: `QuicEndpoint.bind` and `Http3Endpoint.bind`
on `0.0.0.0` also take IPv6 clients. The Ktor server's connectors do not: there `host = "0.0.0.0"` is IPv4 alone
([Ktor server engine](server.md)). A wildcard address is one to bind, not to connect to: `connect` to `0.0.0.0` or `::`
fails at once with `QuicException.ConnectionLost.NoViablePath`; for a server on the same host use `127.0.0.1` or `::1`. A server on a wildcard address answers each client from the address the client sent to,
with the `ksl` socket only: with the portable socket, on a host with several addresses, bind an endpoint to each address
clients use ([Reply addresses](deployment.md#reply-addresses)). The `ksl` socket does not reach IPv6 link-local peers
(`fe80::/10`), whose addresses mean nothing without an interface: `connect` to one fails at once with
`QuicException.ConnectionLost.NoViablePath`, and a server drops their datagrams and counts them in
`EndpointStats.datagramsDroppedStateless`. Use a global, unique local (`fd00::/8`) or IPv4 address on a local network.
With `IoPreference.Portable`, or where `ksl` cannot open its socket, the JVM and Android use the portable NIO socket;
`io.capabilities` says what the socket can do and the core adapts (ECN validation, PMTUD) per path. Kotlin/Native needs the
accelerated socket (Linux, Apple, Windows): without it `bind` throws `QuicException.DontFragmentUnavailable`, and with a
`server` `UnsupportedOperationException`, since `ktor-network`'s socket there cannot set Don't Fragment (ADR-0006). Socket buffer sizes, GSO
and GRO on a server host: [Deploying the HTTP/3 server: The host](deployment.md#the-host).

```kotlin
val client = QuicEndpoint.bind(InetSocketAddress("0.0.0.0", 0))
val connection = client.connect(
    serverAddress,   // an InetSocketAddress; the TLS config carries the name to verify
    quicClientConfig(tlsClientConfig) { this.quic = quic },
)
```

## Opening a stream and echoing

`QuicStream` exposes a ktor-io `ByteReadChannel`/`ByteWriteChannel` pair; closing `output` sends a FIN, cancelling
`input` sends `STOP_SENDING` and the connection survives.

One coroutine at a time reads `input`, and one at a time writes `output`; `flush()` and `flushAndClose()` count as writes.
Reading and writing in two coroutines is fine, and so is any number of streams side by side.

Only the peer's FIN, with every byte before it read, ends `input`: then `isClosedForRead` is true, `readAvailable`
returns -1 and `closedCause` is null. Any other end — a `RESET_STREAM`, a connection closed by either side (also
with code 0), an idle timeout, a stateless reset, our own `stopSending` — fails every read with its cause
(`QuicException.StreamError.Reset`, `QuicException.ConnectionLost`, …): `readAvailable`, `readByte`, `readRemaining`,
`copyTo` and the rest throw instead of reporting an end, and the channel is not `isClosedForRead`. A loop that stops at
-1 therefore cannot take a truncated stream for a complete one; `closedCause` still says why a channel failed. (ktor-io's
own `ByteChannel` reports a cancelled channel as closed and answers -1 from `readAvailable`; `QuicStream.input` does not.)

```kotlin
val stream = connection.openBidi()
stream.output.writeStringUtf8("ping\n")
stream.output.flushAndClose()
val reply = stream.input.readLine(LineEnding.Lenient)
connection.close(code = 0, reason = "done")
```

## Accepting on the server

The server side accepts connections whose handshake already completed, then streams the peer opened in id order.

```kotlin
val server = QuicEndpoint.bind(
    InetSocketAddress("0.0.0.0", 4433),
    quicEndpointConfig { this.server = quicServerConfig(tlsServerConfig) { this.quic = quic } },
)
val incoming = server.accept()
val echoed = incoming.acceptStream()
echoed.output.writeStringUtf8(echoed.input.readLine(LineEnding.Lenient) ?: "")
echoed.output.flushAndClose()
```

A server that serves several names gives its `TlsConfig` an `sniSelector`: each handshake's identity is chosen from its
ClientHello as over TCP ([TLS: Certificate per name](tls.md#certificate-per-name-sni)). The selector runs off the connection's
loop while that handshake waits; a name it refuses closes the connection with CRYPTO_ERROR `unrecognized_name` (0x170),
a failing selector with `internal_error` (0x150). `QuicConnection.localCertificates` is the chosen chain. Retry and the
admission policy act before any TLS session exists, so they are the same with or without a selector.

## 0-RTT (opt-in, experimental)

0-RTT lets a returning client send data with its first flight instead of one round trip later (RFC 9001 section 4.6;
design in [ADR-0015](https://github.com/kuicksilver/kuicksilver/blob/f6871f3eb54bf9aeb4f138b9c96d02be54a02579/docs/adr/0015-0rtt-implementation.md)). It is off on both sides by default.

> **Replay warning.** An attacker who sees the client's first flight can send it to the server again. Write early only
> what is safe to execute twice, and act on anything else only after `awaitHandshake()`. When 0-RTT helps, what must
> not run early and how the server limits replays: [0-RTT](zero-rtt.md), the one page about it.

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val server = QuicEndpoint.bind(addr, quicEndpointConfig {
    this.server = quicServerConfig(tlsServerConfig) { acceptEarlyData = true }   // tickets that allow 0-RTT
})
val client = QuicEndpoint.bind(InetSocketAddress("0.0.0.0", 0))
val config = quicClientConfig(tlsClientConfig) { earlyData = EarlyDataState.Allowed }
val first = client.connect(addr, config)             // a full handshake; the server's ticket arrives shortly after it
// ... the application uses `first`; once the ticket is in, later connections of this endpoint can resume
val c = client.connectEarly(addr, config)            // returns once the 0-RTT keys exist (a full handshake without a ticket)
val s = c.openBidi(); s.output.writeFully(safeRequest); s.output.flush()   // travels in 0-RTT
c.awaitHandshake()                                   // from here the connection is authenticated
println("0-RTT accepted: ${c.earlyDataAccepted}")    // false: the server refused it; null: there was no ticket yet
```

The ticket is not there the moment `connect` returns: the server sends it after the handshake, so a `connectEarly` right
after the first `connect` usually finds none and does a full handshake (`earlyDataAccepted` is then null).

- **Tickets** are kept per client endpoint, used once, and checked against the current trust again before use. The
  remembered transport parameters (RFC 9000 section 7.4.1) set the limits of 0-RTT. Closing the endpoint drops them.
- **Rejection.** When the server refuses 0-RTT (a changed configuration, a stale or replayed ticket), the client resets
  every stream it opened before the handshake completed (RFC 9001 section 4.6.2: it "MUST reset the state of all
  streams"): they fail with `QuicException.StreamError.EarlyDataRejected`, nothing of them reached the server, and
  `earlyDataAccepted` is false. The connection goes on with the server's new limits; send again on new streams what you
  still want. `Http3Connection.request` does that itself for its early requests. If the server chose another ALPN, or
  `EarlyDataState.Required` was asked for, the connection closes with `QuicException.ConnectionLost.ZeroRttRejected`.
- **Datagrams.** `sendDatagram` works before the handshake completed too: the ticket remembers whether the server takes
  datagrams and how large, and they leave in 0-RTT with the same replay risk as early streams. When the server refuses
  0-RTT, the datagrams sent are lost, as any lost datagram is; those still queued go after the handshake, or are dropped
  when the server's new limit no longer lets them through (`stats.datagramsDroppedSend`).
- **Server side.** With `acceptEarlyData = true`, `accept()` returns a connection as soon as its 0-RTT is accepted, so the
  application can answer in 0.5-RTT. `QuicStream.receivedEarly` marks streams whose data came in 0-RTT;
  read it once you have read the data, as a stream can be accepted before any of it arrived.
  `earlyDataContext` binds application settings into tickets, and `Http3Endpoint` puts its SETTINGS there.
- **Client certificates.** A server that asks for client certificates cannot accept 0-RTT: building a
  `QuicServerConfig` with `acceptEarlyData = true` and a `clientAuth` other than `None` throws `IllegalArgumentException`
  ("acceptEarlyData cannot be combined with client certificates"), and the Ktor server's `http3 { earlyData { enabled } }`
  fails the start the same way. A client with an identity may still ask for 0-RTT; such a server never offers it.
- **Keys.** The client drops its 0-RTT key when the 1-RTT key arrives. The server drops its 0-RTT key 3 PTO after the
  first 1-RTT packet (RFC 9001 section 4.9.3).

## Address tokens (NEW_TOKEN)

A server sends each client an address-validation token once the handshake is confirmed (see
[Admission and endpoint limits](quic-servers.md#admission-and-endpoint-limits)). A client that keeps it and shows it on its next
connection to that server skips the Retry round trip a busy or `AlwaysRetry` server asks unvalidated clients for, and
the server's first flight is not held to three times what the client sent. Clients keep nothing by default: give the
client configuration a `tokenStore` (experimental).

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val tokens = MemoryTokenStore(maxServers = 256, tokensPerServer = 4)   // share it between connections
val config = quicClientConfig(tlsClientConfig) { tokenStore = tokens }
val first = client.connect(addr, config)    // the server's NEW_TOKEN lands in `tokens` after the handshake
val next = client.connect(addr, config)     // its Initials carry the token: no Retry
```

> **Privacy.** A token is an identifier the server gave this client: a connection that presents it tells the server it
> comes from the same client as the earlier one, even from another network. Keep a store only where the server may link
> the connections anyway, and drop it when the user or the network identity changes.

- **Keys.** Tokens are kept under `"<server name>:<port>"` (the TLS server name), or the IP literal and port without
  one, so a token never goes to another name on the same address (RFC 9000 section 8.1.3).
- **Single use.** `take` removes the token; the server sends a fresh one on every connection. A Retry replaces the
  token for the rest of that connection's Initials.
- **Bounds.** A connection keeps at most eight NEW_TOKEN tokens of at most 1024 bytes each; every further NEW_TOKEN
  frame spends a glitch token ([Glitch protection](quic-transport.md#glitch-protection)). `MemoryTokenStore` keeps the newest
  `tokensPerServer` per key and the `maxServers` keys used most recently (quic-go's LRU store).
- **Your own store.** `take` runs in the coroutine that calls `connect`, `put` on the endpoint loop; both should be
  quick. A call that has not returned after 250 ms is cancelled (a warning, once per endpoint loop), and a store that
  throws is logged as a warning: either way the connection goes on without a token, so `connect` never waits longer
  than that for the store.
- **One process.** A server's token keys live only in its process: a token survives neither a server restart nor a
  move to another server instance behind the same name (no shared keys between processes in 0.3.0). Such a token is
  treated as absent, so the client only loses the round trip it would have saved. A token presented to a server that no
  longer accepts it (another process, an expired one) costs nothing: the server treats it as absent.

## Serving many connections

`incomingConnections()` turns `accept()` into a `Flow` that completes when the endpoint closes, and
`incomingStreams()` does the same for `acceptStream()`: it completes when the connection ends for any reason, whose
cause stays in `closed`. Cancelling a collector leaves the endpoint or the connection alone.

```kotlin
supervisorScope {                                     // one failing connection or stream does not stop the others
    server.incomingConnections().collect { connection ->
        launch {
            connection.incomingStreams().collect { stream ->
                launch {
                    try {
                        if (stream.isUnidirectional) { stream.input.discard(); return@launch }   // a peer's uni stream: input only
                        val line = stream.input.readLine(LineEnding.Lenient) ?: return@launch
                        stream.output.writeStringUtf8(line + "\n")
                        stream.output.flushAndClose()
                    } catch (e: IOException) { /* the peer reset the stream or left */ }
                }
            }
        }
    }
}
```

A stream id says who opened it and in which directions (RFC 9000 section 2.1): `isUnidirectional` and
`isClientInitiated` read it. A unidirectional stream has one half: ours only `output`, the peer's only `input`; touching
the missing half throws `IllegalStateException`.

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
