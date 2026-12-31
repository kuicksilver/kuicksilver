# QUIC servers: ports, load balancers and limits

Part of [QUIC with Kuicksilver](quic.md).

## Several loops on one port

A server endpoint can run `loops` endpoint loops, each with its own single-threaded dispatcher, its own admission state
and its own reset key; the Retry and NEW_TOKEN keys are shared by the loops, so a token one loop issued validates a
client on any of them. The loop that admits a connection owns it for life: its index is the routing byte of
every connection ID that loop issues (with a QUIC-LB configuration, the loop the ID hashes to). `accept()` is one queue
over all loops, `connect` picks loops in turn, and a connection it opens issues connection IDs that name its loop as well.
No loop ever answers a Stateless Reset for a connection ID that names another loop. The loops share the port in one of
two ways, chosen by the platform (there is no switch):

- **Kernel balancing** (Linux, Android): each loop has its own accelerated socket bound with `SO_REUSEPORT`, and the
  kernel hashes every client flow onto one of them. Receiving, decrypting and sending all run in parallel. A datagram
  that lands on another loop after a NAT rebind is copied to the owner. A Stateless Reset from a peer, which names no
  connection ID of ours, is copied to the loop whose connection holds the peer's reset token.
- **In-process routing** (macOS, iOS, Windows, and any endpoint with a caller-supplied `io`): the loops share one socket.
  Darwin hands a port's unicast datagrams to one `SO_REUSEPORT` socket only, and Windows binds with `SO_EXCLUSIVEADDRUSE`,
  so neither can balance. One receiver thread reads the socket and hands each datagram to the loop its connection ID names
  (a new client's Initial goes to a loop chosen by a keyed hash of its connection ID, the same loop for its
  retransmissions); every loop sends through its own clone of the socket (`ksl_udp_sender`), or through the caller's
  socket under a lock. A migrated or rebound client reaches its loop directly. A Stateless Reset goes to its loop by the
  token here too, and an ICMP Packet Too Big
  (Linux and Android) to every loop, each checking it against its own connections. A loop that falls behind has 512
  datagrams waiting at most: the receiver drops the rest for that loop, counted in `EndpointStats.datagramsDispatchDropped`,
  and never waits for it, so the other loops go on. Each loop's ring holds 512 slots of 1500 bytes on the heap,
  768 KB per loop for each shared socket (the main one and each preferred address). A failed socket fails the loops as
  their own would: the main one ends the endpoint, a preferred-address one takes the preferred address down.

What each mode buys: handshakes (most of a server's CPU) and the work of many connections spread over the loops in both.
In-process routing keeps receiving sequential: one receive system call per datagram on Darwin, so a bulk transfer over
many connections gains less than handshakes do, and the gain stops where that one receiver is saturated. One connection
never runs faster with more loops: it lives on one loop, by design. More loops than cores gain nothing. Measured on an
Apple Silicon Mac with in-process routing ([Benchmarks: Several loops on one socket](https://github.com/kuicksilver/kuicksilver/blob/1c4189ee1e6e0c7ad5d4e9f3024425d262cf3965/docs/benchmarks.md#several-loops-on-one-socket-s34-2026-11-07)):
4 loops complete 3.3–3.5 times the handshakes of one; 8 bulk connections move 1.2–1.3 times the bytes, where the
receiver's one `recvmsg` per datagram is saturated.

Inside each loop a flush visits only the connections something happened to since the last one, and the timers sit in a
heap, so neither grows with the number of idle connections.

```kotlin
val withLoops = QuicEndpointConfig.Builder().apply { this.server = serverConfig; loops = 4 }.build()
```

`QuicEndpoint.bind(InetSocketAddress("0.0.0.0", 4433), withLoops)` then starts the four loops on port 4433.

## Behind a load balancer

Experimental, after draft-ietf-quic-load-balancers-21 (QUIC-LB; a draft, not an RFC, so the format may still change).
Several servers behind one address normally rely on the load balancer hashing the 4-tuple, which breaks when a client's
address changes ([Deploying: Connection IDs and several instances](deployment.md#connection-ids-and-several-instances)).
A QUIC-LB load balancer routes by connection ID instead: each server writes its server ID into every connection ID it
issues, and the balancer reads it back. Give the endpoint the configuration your load balancer's configuration agent
assigned this server:

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val lbKey = KslQuicCrypto.newLoadBalancerKey(keyBytes) // wipes keyBytes; the endpoint takes its own copy
val lb =
    QuicLbConfig(
        configId = 1,
        serverId = byteArrayOf(0x31, 0x44, 0x1a),
        nonceLength = 4,
        key = lbKey,
        nonceReservation = reservation,
    )
val behindLb =
    quicEndpointConfig {
        server = serverConfig
        loadBalancer = lb   // 1 + 3 + 4 = 8 bytes: the default connectionIdLength
    }
```

A connection ID is then `first octet || server ID || nonce`: the first octet carries `configId` (0..6) in its three high
bits and the length of the rest in its five low bits. With an AES `key` the server ID and nonce are encrypted (one AES
block when they are 16 bytes together, a four-pass Feistel network otherwise), so only the load balancer can tell which
server a connection is on; without one they travel in clear, and the server then hands each connection only its
handshake ID (no NEW_CONNECTION_ID, as the draft asks, so clients cannot migrate to a new ID). The key bytes go into the
native layer once (`newLoadBalancerKey` wipes your array); an endpoint takes its own copy when it is given the
configuration, so you may close your handle after `bind` or `updateLoadBalancer`. The endpoint's `connectionIdLength` must equal `1 + serverId + nonceLength` and be at least 8; a plaintext configuration
cannot be combined with a `preferredAddress`.

Nonces come from a counter, permuted with a key derived from the configuration key (in clear, from the reservation's `secret()`),
so they show no pattern and none repeats: every endpoint of the process that uses the same key and nonce length (in
clear, the same nonce length), with any server ID, draws from one counter. These counters live as long as the process.
The draft forbids reusing a nonce (section 9.6), and a new process knows nothing of the last one's counter, so every
configuration brings a `nonceReservation` (`reservation` above: your implementation of `QuicLbNonceReservation`), with a
key as well as in clear: `QuicLbConfig` refuses one without. A reservation keeps a high-water mark durably: `load()` reads
it, and `advance(from, to)` stores the next one, a block of 65,536 nonces ahead of need. The next process starts past it. In
clear the reservation also keeps a 16-byte random `secret()` that keys the permutation. It holds one mark, so each key and
nonce length (in clear, each nonce length) needs its own instance and its own store: an instance that another one uses is
refused with `IllegalArgumentException`. A store in a file, on the JVM:

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
// 24 bytes on a local disk: the mark (8), then the secret (16). Whoever sets the server up makes the file, once.
class FileNonceReservation(
    private val file: Path,
) : QuicLbNonceReservation {
    // no CREATE: a file that is gone is an error, not a mark of 0
    @Synchronized
    private fun <T> open(use: (FileChannel) -> T): T = FileChannel.open(file, READ, WRITE).use(use)

    private fun FileChannel.bytes(
        at: Long,
        size: Int,
    ): ByteBuffer {
        val b = ByteBuffer.allocate(size)
        while (b.hasRemaining()) if (read(b, at + b.position()) < 0) throw EOFException("$file is cut short")
        return b.flip()
    }

    override fun load(): Long = open { it.bytes(0, 8).getLong() }

    override fun advance(
        from: Long,
        to: Long,
    ): Boolean =
        open { ch ->
            // tryLock, not lock: the call must end in bounded time; a failed one is tried again
            val lock = ch.tryLock() ?: throw IOException("another process has $file locked")
            lock.use {
                if (ch.bytes(0, 8).getLong() != from) return@open false
                val b = ByteBuffer.allocate(8).putLong(to).flip()
                while (b.hasRemaining()) ch.write(b, b.position().toLong())
                ch.force(true) // on disk before the nonces are used
                true
            }
        }

    override fun secret(): ByteArray = open { ch -> ByteArray(16).also { ch.bytes(8, 16).get(it) } }
}
```

Its imports are `java.nio.ByteBuffer`, `java.nio.channels.FileChannel`, `java.nio.file.Path`,
`java.nio.file.StandardOpenOption.READ` and `.WRITE`, `java.io.IOException` and `java.io.EOFException`. Make the file once per
server ID and key, before the first start, with 8 zero bytes and 16 random ones.

What a store must do:

- **Compare and write in one atomic step.** `advance` stores `to` only while the stored mark still is `from`, and answers
  false otherwise: another process reserved a block meanwhile, and this one goes on past it. With that, the old and the new
  process of a rolling update may overlap on one store: they reserve different blocks, and the mark never goes down. Without
  it, two processes can use the same nonces. A file store holds a lock around both, as above; a database runs one conditional
  update (`UPDATE … SET mark = :to WHERE mark = :from`, true when it changed a row). Only a store that one process at a time
  ever uses, not even during an update, may do without.
- **Be durable before `advance` returns.** The nonces below `to` are used next. A crash skips the rest of a block and never
  reuses one, and so does a write whose answer was lost.
- **Throw when it cannot read or store**, and never answer 0 for a store that is missing or damaged (a mark below 0 is
  refused). A `load()` that throws while the endpoint is built, or in `updateLoadBalancer`, fails that call. Later failures
  are retried after a back-off counted in receive batches (one, doubling to 1,024, times the loops; about one try a round,
  nothing drawn meanwhile) and counted in `EndpointStats.loadBalancerReservationFailures`; once the reserved nonces are used
  up, the requests in between get an unroutable ID.
- **Return in bounded time.** Both calls also run on the endpoint's loops.

**One store per server.** The servers of a pool share the key and differ in their server IDs, and each server keeps a store of
its own, which goes with its server ID and key:

- Server IDs that one process uses under one key share one store: give their configurations the same instance (the endpoint
  refuses another one). After such a change, keep using that store.
- When a server ID moves to another host, move its store with it (a copy, when the old host goes on under the key with another
  server ID). **An empty store under a server ID and key that were in use
  before repeats the connection IDs of then, one by one** (the nonces follow from the key), and the endpoint cannot notice it.
- When a store is lost, use a new key.
- Do not use one server ID first in clear and then encrypted, or the other way round (draft section 9.7): the endpoint
  refuses it only as long as the process runs.

To roll out a new configuration (a new key, say), give it to the load balancers first, then to each server:

```kotlin
val nextKey = KslQuicCrypto.newLoadBalancerKey(nextKeyBytes)
val next =
    QuicLbConfig(
        configId = 2,
        serverId = byteArrayOf(0x31, 0x44, 0x1a),
        nonceLength = 4,
        key = nextKey,
        nonceReservation = nextReservation, // a new key is a new nonce space: its own store
    )
endpoint.updateLoadBalancer(next)
```

New connection IDs use it at once, and every live connection gets one NEW_CONNECTION_ID under it that retires its
earlier IDs; those keep routing (and can still be answered with a Stateless Reset) until the client retired them. A
second change while a connection's client has not yet retired what the first one asked for waits for those retirements
(RFC 9000 section 5.1.2), then goes out. A codepoint that the current or previous configuration holds can only be given
that same configuration again. Pass `null` when the server has no valid configuration: it then issues unroutable IDs
(codepoint `0b111`, which the balancer routes by 4-tuple), gives new connections a single ID and
`disable_active_migration`, and live connections keep the IDs they have and get no new ones. The same happens on its own
when a configuration's nonces run out: after 2^(8 x `nonceLength`) nonces of its key (2^32 for 4 bytes, shared by every
endpoint of the process with that key; Retry packets and connection attempts draw them too, at most at the stateless
rate limits), counted in `EndpointStats.loadBalancerNoncesExhausted` and logged at `Warn`; then roll out a new key. A
connection that had its full set of IDs then keeps them and gets no more; one whose configuration changes to plaintext
gets exactly one plaintext ID. A
server ID used in clear must never be used encrypted, or the other way round (the call refuses it).

The Ktor server takes the configuration as `http3 { endpoint { loadBalancer } }` (its connection ID length follows) and changes it with `engine.updateLoadBalancer(next)`;
`Http3Endpoint.updateLoadBalancer` does the same for an HTTP/3 endpoint, and `EndpointCore.updateLoadBalancer` for a
sans-IO endpoint driven by your own loop.

With several loops on one port, every loop issues IDs of the same configuration; the loop that owns an ID is the one it
hashes to under a key the loops share (whatever the ID's codepoint), so a datagram that lands on another loop is still
forwarded to its owner. A loop that draws a nonce whose ID hashes to another loop keeps it for that loop (up to 1,024 per
loop); past that it issues the ID itself and the group records the exception (up to 65,536 live IDs, each leaving
with its ID; when that many live, the nonce is spent unused rather than any live exception dropped). The SCID of a Retry takes no exception (a client that never comes back would
never release it): its nonce is spent unused past a full pool, counted in `EndpointStats.loadBalancerNoncesWasted`. After
a Retry the connection keeps that SCID as its one server ID; one of the previous configuration then gets the change's
NEW_CONNECTION_ID that retires it, and an unroutable one made only because no nonce was reserved is replaced. An
update builds the new configuration on `Dispatchers.IO` (a reservation's first `advance` may fsync there), off the
endpoint's loops, and switches to it on them, one update at a time; a caller cancelled after the switch leaves it in force. The call cannot be
cancelled while it waits for the reservation or for a loop: a store that hangs, or a wedged loop, holds it (a
group switches on loop 0 and the other loops move their connections in the background, after the call returned; one
that does not within 5 s is logged and moves them once it runs again).
Later stores run on the loop that draws past half a block; after a failed store the retries are paced by the receive
batches of every loop (never by the requests themselves, so a flood of them cannot drive it), with the back-off scaled
by the number of loops, so
the group makes about one try a round however its traffic is spread. The hash also takes a client's random
first Initial DCID for one of ours one time in 32 (when its first octet happens to encode our length); that client's
datagrams then all go to the loop the DCID hashes to: an extra copy between loops for about 1 in 32 new connections. The
Stateless Reset rule stays: a loop answers an unknown connection ID only when the stateless rate limit would let the
answer out, it carries the current or previous configuration's codepoint, decrypts to this server's ID (within a budget
of decryptions a second, per address and in total) and hashes to that loop; unroutable IDs are never answered.

## Admission and endpoint limits

A server decides per new client Initial whether to create a connection. `handleDatagram` runs only cheap checks on an
unknown Initial (1200 bytes, a supported version, a DCID of at least 8 bytes, no reflective source port such as 53 or
123) and copies it into a bounded queue of `expert { initialAdmissionQueue }` (1024) entries; the loop then calls `processPending` once
per receive batch. That step checks the Retry token, the accept queue, the hard limits (`maxConnections`,
`maxConnectionsPerIp`, 256 per IP by default; both count the whole endpoint, every loop, as `acceptQueue` does; a client
beyond one is refused as for a full accept queue, below) and asks `ConnectionAdmission.admit(attempt)`, which answers `Allow`,
`Retry`, `Drop` or `Close(code)`. `acceptQueue` (128 by default, shared by all loops) counts only the connections
waiting for `accept()`, not the handshakes in flight (unvalidated Initials from spoofed sources must not lock real
clients out). While it is full, a new client Initial is answered statelessly with an Initial CONNECTION_CLOSE carrying
CONNECTION_REFUSED (0x02), under the same rate limits as Retry and Version Negotiation: the client's `connect` fails
at once with `ConnectionLost.TransportClosed(code = 0x02)` and no TLS handshake is spent on it. The queue never holds
more: a handshake admitted earlier that completes while `acceptQueue` connections wait is closed with
CONNECTION_REFUSED as well. An application whose `accept()` loop lags behind bursts raises `acceptQueue`. Handshakes in
flight are bounded by `maxConnections`, `maxConnectionsPerIp` and the admission policy (Retry). They never fill the two
limits by themselves: the last quarter of the places of each (at least one, at most 256) goes only to clients whose
address a Retry or NEW_TOKEN token proved, and an unvalidated client that the policy allows gets a Retry for one of them.

```kotlin
val config = quicEndpointConfig {
    server = serverConfig
    admission = ConnectionAdmission.default(maxInflightHandshakes = 256, maxHandshakeBufferBytes = 8L * 1024 * 1024)
    maxConnectionsPerIp = 64
    maxConnectionLifetime = 12.hours        // closed with NO_ERROR when it passes
}
```

The default policy asks an unvalidated client for a Retry when the attempt would be more than `maxInflightHandshakes`
concurrent handshakes or the unfinished handshakes already hold more than `maxHandshakeBufferBytes`, and always lets in
a client whose Retry or NEW_TOKEN token already validated its address (the hard limits still apply); `ConnectionAdmission.AlwaysRetry` makes
every unvalidated client prove its address first. A `Retry` for an attempt whose Retry token already validated the
address is a contract violation: the endpoint drops the Initial and counts it in `EndpointStats.admissionContractViolations`
instead of sending a second Retry. An exception out of `admit` is treated as `Drop` and counted the same way. Stateless
answers (Retry, Version Negotiation, Stateless Reset, INVALID_TOKEN close) are rate limited per address
(`expert { statelessPerAddressPerSecond }`, 8) and in total (`expert { statelessTotalPerSecond }`, 1000), both in
`quicEndpointConfig { }`; Stateless Resets have a budget of their own under the same two limits, so the packets of
connections lost in a crash do not hold up the Retry of new clients. `QuicEndpoint.stats` exposes every
counter, summed over the loops (see [Observability](quic-operations.md#observability)).

**NEW_TOKEN.** Once a connection's handshake is confirmed, the server sends the client one address-validation token
(RFC 9000 section 8.1.3), and one more each time the client is validated on a new IP address, at most four per
connection. A client that shows such a token on a later connection from the same IP address arrives as a validated
`ConnectionAttempt` (`addressValidated = true`): `AlwaysRetry` lets it in without a Retry, and the server's first flight
is not held to three times what the client sent. The token is `0x02 | nonce | AEAD(issuedAt)` under keys that live only
in this process (shared by every loop, rotated hourly; tokens do not survive a restart and do not work on another
instance), bound to the client's IP address but not its port, valid for
`QuicServerConfig.newTokenLifetime` (24 hours; null issues none) and accepted once: a register of the tokens it
accepted, kept for at least the lifetime, treats a second use as no token.

The register holds at least `newTokenReplayCapacity` tokens per lifetime (1,048,576 by default). Its memory grows with
its load: 128 KiB when the first token is shown, doubled as stripes fill, up to about 32 bytes per token (32 MiB at the
default, rounded up to a power of two). It never forgets a token early: once it is full
(first in parts, as its 64 stripes fill unevenly), a returning client's token is treated as absent, not accepted
twice, so the client gets whatever the policy gives a client without a token (a Retry under `AlwaysRetry` or under
load). Entries age out one to two lifetimes after they were added. A server that expects more returning clients per
lifetime raises the capacity or shortens the lifetime (the register only has to cover one lifetime); a rising
`newTokensRejected` with normal traffic says it is full. An attacker can fill it only with tokens it was issued: one
completed handshake per token (four per connection at most, each for another IP it owns), each shown once from its
IP, so filling the default takes over a million connections within a day, about 12 a second for 24 hours, and costs
honest clients only the round trip their tokens would have saved.

A token that does not validate (forged, expired, another IP, used before) is never refused with INVALID_TOKEN; the
Initial is treated as one without a token, and `newTokensRejected` counts it. A policy may still answer a token holder
with a Retry. Clients keep tokens only with a `tokenStore` ([Address tokens](quic-connections.md#address-tokens-new_token)).

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val config = quicEndpointConfig {
    server = quicServerConfig(tlsServerConfig) { newTokenLifetime = 6.hours }   // null: issue none
    admission = ConnectionAdmission.AlwaysRetry   // returning clients with a token skip the Retry
}
```

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
