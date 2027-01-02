# QUIC transport: congestion, paths and resets

Part of [QUIC with Kuicksilver](quic.md).

## Congestion control

Every path runs CUBIC with HyStart++ (RFC 9438, RFC 9406) by default; NewReno stays available through
`quicConfig { congestionController = { NewReno() } }`, and any `CongestionController` implementation can be plugged in.
The controller sees packets sent, acknowledged and lost, ECN marks, MTU changes and RTT samples (`onRttSample`), and
answers with the window, the pacing rate and the burst size. Every ECN-CE report reaches `onEcnCe`, and like `onLoss`
the controller reduces at most once per recovery period, which losses and CE reports share (RFC 9002 appendix B.6): a
custom controller applies that check itself. A connection that migrates to a new IP starts the new path
from the initial window; a NAT rebinding keeps the state.

### Choosing a congestion controller

| Controller | Select with | When |
|---|---|---|
| `Cubic` (default) | nothing | general use; shares a bottleneck predictably with TCP and other QUIC stacks |
| `NewReno` | `congestionController = { NewReno() }` | reference behaviour, tests |
| `Bbr` (experimental) | `congestionController = { Bbr() }` | lossy paths (radio, long-haul) and deep buffers where a loss-based controller collapses or bloats the queue |

`Bbr` implements BBRv3 as specified by draft-ietf-ccwg-bbr-06: it paces at a windowed maximum of measured delivery rates and
keeps about two bandwidth-delay products in flight, probes for more bandwidth every 2 to 3 seconds (or sooner on short
paths), and drains the queue for 200 ms every 5 seconds (ProbeRTT) to refresh its minimum RTT. Loss counts only above 2 %
of a probe's flight, and outside probes it trims the short-term model by 30 % per lossy round; an ECN-CE mark counts as a
loss. When every packet of a loss episode is acknowledged after all (reordering, a delay spike), BBR undoes the episode:
window, bounds and the interrupted probe or Startup come back. After an idle period it paces at its bandwidth estimate
instead of bursting its window, and it is paced even on sub-millisecond paths. A new peer address starts a fresh model; a
NAT rebinding keeps it. PMTUD changes keep the model in bytes and move the 4-datagram floor.

When to use it: lossy paths (radio, long-haul) where a loss-based controller collapses, deep buffers where it bloats the
queue, and paths with reordering. Keep CUBIC where the flow shares a bottleneck with TCP or other QUIC stacks and fairness
matters more than throughput.

On the simulator (virtual time; 50 Mbit/s, 40 ms, a buffer of one BDP unless noted; mean of 3 seeds; queue is the
bottleneck's time-averaged queueing delay; `BbrSimulationTest`, `BbrHarshScenarioTest`, `BbrHighRateScenarioTest`):

| Scenario | BBR | CUBIC |
|---|---|---|
| 1 % random loss | 37-40 Mbit/s | 2.7-2.9 Mbit/s |
| 10 % random loss | 1.3 Mbit/s | 0.7 Mbit/s |
| 1 % reordered by 8 ms | 43.5 Mbit/s | 3.0 Mbit/s |
| clean, 4 BDP buffer | 46.7 Mbit/s, queue 2.2 ms, no loss | 48.1 Mbit/s, queue 111 ms |
| clean, 8 BDP buffer | 46.7 Mbit/s, queue 2.3 ms | 48.0 Mbit/s, queue 274 ms |
| 0.25 BDP buffer | 46.7 Mbit/s | 47.6 Mbit/s |
| ACKs aggregated into 8 ms batches | 47.1 Mbit/s, queue 5.2 ms | 48.1 Mbit/s, queue 33.9 ms |
| 3 of 4 ACKs lost | 43.5 Mbit/s, queue 3.2 ms | 43.7 Mbit/s, queue 26.9 ms |
| 300 ms RTT | 44.9 Mbit/s, queue 76 ms | 47.4 Mbit/s, queue 211 ms |
| 1 ms RTT | 47.6 Mbit/s | 48.3 Mbit/s |
| 50 -> 5 -> 50 Mbit/s steps | 4.8 Mbit/s at 5, 46.7 after the rise | 4.8, 48.2 |
| 2 s blackhole | half the link 0.4 s after it ends | 1.2 s |
| ECN marking above 5 ms of queue | 46.5 Mbit/s, queue 0.3 ms | 43.3 Mbit/s, queue 1.5 ms |
| 1 Gbit/s, 10 ms, after 8 s idle | 948 Mbit/s, no stall | 955 Mbit/s |
| 1 Gbit/s, 0.2 ms RTT | 965 Mbit/s | 965 Mbit/s |

Caveats: BBR is experimental here (the draft is, too) and its API may change. Next to a loss-based flow it takes more or
less than half depending on the buffer: sharing one BDP of buffer with CUBIC, BBR took 67-74 % (3 seeds); in an 8 BDP
buffer the two split about evenly but CUBIC keeps the queue at 245 ms. Two BBR flows converge slowly: a flow starting 2 s after another had
29-35 % of its rate over 5-10 s, 41-48 % over 15-20 s and 43-59 % over 20-40 s (3 seeds); with 40 ms against 100 ms RTT the
longer flow got 55 % of the shorter one's rate. After the bottleneck rate drops, BBR keeps the old estimate for up to two
probe cycles and fills the buffer as CUBIC does (400 ms of queue at 5 Mbit/s in the step scenario). Above about 2 % random loss BBRv3 backs off every lossy round by design and
runs near its 4-datagram floor. At RTTs above about 1.5 s the 5 s ProbeRTT interrupts Startup's 3-round plateau test, so
Startup ends only on loss (a finite buffer ends it). Pass `Bbr(random = ...)` to seed the probe jitter; without it the
jitter is derived from send and ACK times. Each path gets its own controller, so return a fresh `Bbr()` from the factory.

When the socket refuses datagrams (a send that fails, or a full send buffer that takes only part of a batch; the portable
JVM socket waits up to 5 ms once for room), the rest of the batch is lost: loss recovery repairs it and
`stats.datagramsDroppedSocket` counts it per connection, and with it every single datagram the system refused (a firewall, a
missing route, a local address that left the host, a size above the MTU the system knows). A steady rise there means the
host, not the network, loses them. Refusals other than for the size are logged at `Warn`, each errno once per socket and at
most eight per socket.

## Path MTU

Datagrams start at 1200 bytes, or at `pathMtu { initial }` (see [Tunnels and NAT paths](#tunnels-and-nat-paths-wireguard)).
On a socket that sets DF, DPLPMTUD (RFC 8899) probes upwards with PING+PADDING packets
towards min(`pathMtu { maxReceive }`, `pathMtu { maxSend }`, the peer's `max_udp_payload_size`) (1452 by default; `QuicEndpoint` refuses a value above
its 1500-byte datagram slots at `bind`/`connect`, the sans-IO core takes up to 65527), twenty bytes at a time, at most three tries per
size; probes count in the congestion window but their loss is not a congestion signal. Three consecutive lost large
datagrams, or two PTOs in a row while a datagram above 1200 is unanswered (one PTO while the path has acknowledged nothing yet; during the handshake too), mean the path shrank: the connection drops back to 1200, tells
the congestion controller, waits a minute, and searches again. A peer that only stalled looks the same, so once it answers again
one probe of the old size goes, and restores it at once when it gets through (not twice within a minute); a successful search repeats every ten minutes. The core
raises `MtuUpdated(path, mtu)`, `stats.pathMtu` and `maxDatagramSize` follow, and queued datagrams that no longer fit are
dropped (`stats.datagramsDroppedSend`). `pathMtu { discovery = false }` keeps `pathMtu { initial }` (1200 by default) as the ceiling. The
portable socket sets DF on all its traffic
(RFC 9000 section 14), in probe mode where the system takes it (Linux, Android, Windows; through `ksl` on the JVM), else
in DO mode, where a forged ICMP message can make the system refuse sends to the peer: such a refusal of a datagram of at
most 1200 bytes closes that path, or ends the connection with NO_VIABLE_PATH (an HTTP/3 client falls back to TCP). A
socket that cannot set DF is not used for QUIC (`QuicException.DontFragmentUnavailable`). It reports no DF capability,
so there the MTU stays 1200 and the search does not run; the accelerated socket sets DF (in probe mode on Linux, Android and Windows; Darwin has no probe mode) and the
search runs (1452 on loopback).

ICMP helps only as a hint (`pathMtu { icmpHints }`, on by default; RFC 8899 section 4.6). On Linux and Android the
accelerated socket reads ICMP Packet Too Big messages, and every accelerated socket reports a send the kernel refused as
too large (EMSGSIZE). A Packet Too Big counts only when it quotes one of the connection's own packets on its active path
and leaves at least 1200 bytes of payload, and an endpoint looks at no more than 64 a second (`EndpointStats.ptbAccepted`,
`ptbIgnored`). A reported size above the one in use ends the larger probes at once instead of after three lost tries. One
below it drops the MTU to 1200 at once, provisionally: a probe of the old size follows, and when it is acknowledged the
old size comes back and further Packet Too Big messages are ignored for ten minutes (only a probe sent after the drop
counts); when it is lost the search starts again from 1200, trying the reported size first (without the minute's
black-hole pause). EMSGSIZE on a probe settles that size at once. ICMP is easy to forge, so nothing else trusts it: a
forged message costs about one probe round trip at 1200 bytes every ten minutes (the probe goes once the congestion
window has room for it), and with zero-length connection IDs, where the quote proves only the address and port, a
Packet Too Big is ignored altogether. A congestion window still at its initial value when the size drops stays at the
smaller initial window after a restore: an MTU change never raises the window in bytes (RFC 8899 section 3 item 7).

| Platform | Hints |
|---|---|
| Linux, Android (accelerated socket) | Packet Too Big and EMSGSIZE (with several loops on one shared socket, each Packet Too Big is offered to every loop, each counting it as accepted or ignored; one a loop has no room for counts as ignored) |
| macOS, iOS, Windows (accelerated socket) | EMSGSIZE only (no usable ICMP for an unconnected socket) |
| Portable socket (NIO, ktor-network) | none (no DF) |

### Tunnels and NAT paths (WireGuard)

A tunnel lowers the MTU below what the search would try first, and a NAT or a firewall may drop large datagrams without an
ICMP message. Inside WireGuard (interface MTU 1420) a UDP payload of at most 1392 bytes fits over IPv4 and 1372 over IPv6
(1420 minus the 20- or 40-byte IP header and the 8-byte UDP header). Two options of `pathMtu { }` tune the size for such a path:

- `initial` (1200..65527, default 1200; less is refused, RFC 9000 section 14): the size the connection's first path
  starts with, Initial packets included, which are padded to it (section 14.1: they "MAY exceed 1200 bytes if the sender
  believes that the network path and peer both support the size"). A value above `maxSend` or `maxReceive`
  is lowered to it, and to the peer's `max_udp_payload_size` once its transport parameters arrive (a client's first flight goes
  before that; a server knows the client's from its first Initial). Only a socket that sets DF uses it; elsewhere the size stays 1200.
- `maxSend` (1200..65527, default 65527: no cap of its own): the largest datagram sent, initial size and DPLPMTUD
  probes included (RFC 8899 section 4.4: "The MAX_PLPMTU MAY be reduced by an application that sets a maximum to the size of
  datagrams it will send"). Unlike `maxReceive` it is not advertised, so the peer's datagrams to us are not limited by it.

The configured size is a guess, not a fact, so a wrong one cannot break a connection for good: DPLPMTUD's black-hole detection
watches it from the first datagram, judging the datagram's size, so a datagram that coalesces several smaller packets (an
Initial with a 0-RTT packet, a resumed server's Initial and Handshake) counts as large too. A client whose 1400-byte Initials
vanish on a 1300-byte path falls back to 1200 at its first PTO (while nothing has been acknowledged, one PTO is enough), about
1 s into the handshake at the default `initialRtt`, and the handshake completes; the same holds for a server's first flight,
so even two misconfigured ends finish in about 2–3 s. Should the 1400-byte datagram be acknowledged after all (a slow first
answer), the size comes back. On a path whose RTT is above about 1 s (satellite, a congested mobile link) the first answer
may come after that PTO: the fallback is then spurious, and when the acknowledgment of the large datagram is lost too, the
size stays at 1200 until the first application data after the handshake, when one probe of the old size restores it.
A path that stops carrying the size later falls back after two PTOs or three lost large datagrams. A 0-RTT flight stays within the
`max_udp_payload_size` the ticket remembers (RFC 9000 section 7.4.1). The kernel's EMSGSIZE for a regular datagram above its
interface MTU (a start above a tunnel's MTU on the sending host) does not shortcut this: such a datagram counts as lost and the
PTO rule falls back, because on some systems a forged Packet Too Big that the kernel cached can cause the same error, and only
the probe in flight is settled by it. With `discovery` on, the search goes on upwards from the start;
with `discovery = false` the start is also the ceiling, and after a fall back probes only go up to it again. A path to another IP
address (a migration) starts at 1200, since its MTU is unknown; a NAT rebinding keeps the size and its black-hole detection.

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val tunnel = quicConfig {
    pathMtu { initial = 1350 }   // the handshake at 1350 bytes: fits WireGuard over IPv4 and IPv6
    pathMtu { maxSend = 1372 }   // never more than WireGuard carries over IPv6; DPLPMTUD searches up to it
}
```

A Ktor server started with `EngineMain` takes the same options as `application.conf` keys under `kuicksilver.http3.quic`, the path of `http3 { quic { } }`
([configuration reference](configuration-ktor.md#hocon-keys)); the `kuicksilver-ktor-server` tests load this block as it stands:

```hocon
kuicksilver.http3 {
    quic {
        pathMtu {
            initial = 1350
            maxSend = 1372
            discovery = true           # false: never above pathMtu.initial
        }
        maxIdleTimeout = 60s
        keepAlive = 15s                # PINGs keep a NAT's UDP mapping open while the application is quiet
    }
}
```

## ECN

Each path validates ECN before relying on it (RFC 9000 section 13.4): the first ten packets go out with ECT(0); the peer's
ACK_ECN counts must appear, never shrink and cover every newly acknowledged marked packet, and the path must not lose all
ten test packets. A path that fails never marks again; a new path validates afresh. Received marks are counted per packet
number space only for datagrams whose packets were processed, and a CE increase reported by the peer is one congestion
event per recovery period, the same recovery period a loss starts. The portable socket marks every datagram through IP_TOS (`ecnSend`) but cannot read marks, so
with it the peer's validation of our direction needs an accelerated socket on the peer; the accelerated socket (Linux,
Android, Apple, and Windows where `IP_ECN` is accepted, probed when the socket opens) marks and reads per datagram, and two of them validate both directions
(`Capable`). Because the portable socket
marks the whole socket, a failed validation on any of its paths clears IP_TOS for every connection on it (they all
show `Disabled` from then on: a socket's `capabilities` that lose `ecnSend` or `df` reach the paths already on it, which
stop marking or stop PMTUD and fall back to 1200 bytes; a gain applies to new paths only); the accelerated
socket keeps marking, and only the failed path sends NotEct, so one client whose path bleaches marks does not turn ECN off
for the server's other clients. `stats.ecnState` (an `EcnState`) says
where a connection stands: `Disabled`, `Testing`, `Unknown`, `Capable` or `Failed`.

## Key update

The core rotates 1-RTT keys as RFC 9001 section 6 describes: the next generation is derived when the current one is
installed, a peer's update is followed automatically, and packets of the previous phase still decrypt until three PTOs
after the first packet of the new phase arrived. A caller driving `ConnectionCore` directly can start an update once the
handshake is confirmed and, for a later update, three PTOs after the peer acknowledged the current phase (section 6.5):

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
if (core.initiateKeyUpdate(now)) println("key phase ${core.stats.keyUpdates}")   // false while RFC 9001 section 6.1 forbids it
```

The coroutine API exposes the same as `QuicConnection.keyUpdate()`, which suspends until RFC 9001 section 6.1 allows
the update:

```kotlin
connection.keyUpdate()
println(connection.stats.keyUpdates)   // ours and the peer's
```

The AEAD limits of RFC 9001 section 6.6 are enforced without configuration: at 7/8 of the confidentiality limit of an
AES-GCM key the core updates keys on its own, and a connection that cannot update in time closes with
`AEAD_LIMIT_REACHED`; too many packets failing authentication close it the same way (`stats.authenticationFailures`).

## Stateless reset

When a peer that keeps its reset key loses its state (a restart, a crash) it answers our packets with a Stateless Reset
(RFC 9000 section 10.3).
The connection then completes `closed` with `QuicException.ConnectionLost.StatelessReset`, every stream fails with the
same cause, and nothing more is sent. Tokens are derived from a per-endpoint key that lives inside the native layer, so
a server that restarts cannot reset connections of its previous life; a client has no way to learn the key from the
connection IDs it sees. Datagrams that merely look like a reset are counted in `stats.invalidResets` and ignored.

## Migration and paths

**Preferred address (server, experimental).** `quicServerConfig(tls) { preferredAddress = PreferredAddress(ipv4, ipv6) }`
makes the endpoint also listen on those addresses and offer them to clients in `preferred_address` (RFC 9000 section
9.6), for example a server behind an anycast or load-balanced address that wants clients on its own unicast address. A
client that moves there validates the path first; the server switches its connection to the preferred socket only once it
validated the client's address there too (until then everything non-probing leaves the original socket), reports
`PathChangeReason.PreferredAddress` and closes the original path. Nothing else happens on a preferred socket: a new
connection is never started there, and nothing is answered statelessly. With `migration { allow = false }` a move to the
preferred address is still taken, but only from the client's current address. With several loops every loop listens on
the preferred addresses as on the main one: with `SO_REUSEPORT` where the kernel balances, else on one shared socket per
address. Each preferred socket binds the literal address it
advertises (there is no NAT indirection: behind a NAT, advertise an address the server owns), which must not be the
endpoint's own (`bind` refuses the same IP and port, the port of a socket bound to `0.0.0.0` for an IPv4 address, or
the port of one bound to `::` for either family) nor use a reflection port (53, 123, 1900, 5353, 11211). If a preferred
socket fails later, the endpoint degrades rather than failing. The preferred address is served by every loop or by none,
so with several loops the whole group takes it down: every loop closes its preferred sockets and stops offering the
address to new connections; connections that had moved there are closed with INTERNAL_ERROR, and a validation of the
preferred address still under way fails, leaving its connection on the original address (RFC 9000 section 9.6.1).
The close is attempted, but no socket is left on the preferred address to send it from, so a client that had moved
there may not receive it and ends at its idle timeout instead. Datagrams still arriving for the preferred address are
dropped (`datagramsDroppedStateless`), never answered from the main socket. The failure is logged as a warning and
counted once in `EndpointStats.preferredAddressFailures`; everything on the main socket goes on.

A client follows a server's preferred address by default (`migration { followPreferredAddress }`; RFC 9000 section 9.6):
once the handshake is confirmed it validates a path to the address of the family it uses, with the server's
sequence-1 connection ID, and moves there when the server answers. Only probes go there before that, and a failed
validation leaves the connection where it was. A server reached on a public address cannot send the client to a
loopback, link-local or private address, and nobody to an unspecified, multicast or broadcast one (the `Alt-Svc` rule).
The server's `disable_active_migration` does not stop the move, and after it the client may migrate. A `migrate` while
the preferred address is still being validated validates both from the new socket (RFC 9000 section 9.6.3): the
original address on the new path, and the preferred address once more. If the preferred address answers first, the new
path takes it, and `migrate` moves the connection there (the returned `PathEvent.Changed` names the new path, whose
`remote` is the preferred address); otherwise the move goes to the original address, and the preferred address, should it
still validate, moves the connection there with `PathChangeReason.PreferredAddress`.

A server follows a client that changes address (RFC 9000 section 9). The first 1-RTT packet from a new address opens a
path under validation: the server sends a `PATH_CHALLENGE` there (and to the previous address, against an off-path
attacker replaying the client's packets), limits what it sends to the unvalidated address to three times what it
received from it, and moves the connection only on a non-probing packet with the highest packet number seen. A NAT
rebinding (same IP, new port) keeps the congestion window and RTT; a new IP starts from the initial window. When the
new path never answers within three times the larger of the PTO and a new path's PTO (about 3 s) the server returns to the last validated path. A rebinding
that happens before the handshake is complete (the client's retransmitted Initials arrive from a new port) cannot be
answered yet: the server follows the latest decrypted Initial or Handshake packet, with a fresh three-times budget for
the new address, sends a `PATH_CHALLENGE` there first and repeats it every PTO (the client answers once it holds
1-RTT keys), and lets the handshake itself validate the address: a challenge that is never answered settles the path
rather than closing the connection. A `PATH_CHALLENGE` of the active path always travels in its own 1200-byte
datagram ahead of everything else, and no PMTU probe goes to an address still under validation. The core
reports `PathEvent.Changed(old, new, reason)`, `PathEvent.Validated(path)` and `PathEvent.Failed(path)` events, and `pathState(id)`
answers for any path (`Closed` once a path was closed or evicted, `Unknown` for an id never issued). Every migration and every 10 000 packets the connection switches to an unused connection ID of the
peer and retires the old one; a connection ID the peer retired keeps routing for 3 × PTO so packets in flight still
arrive (at most 32 retired IDs per connection route at once; beyond that the oldest stops early). `migration { allow = false }` advertises `disable_active_migration` and drops datagrams from other addresses; a
move to a loopback or link-local address from a connection that did not start on one is refused unless
`migration { allowToLoopback }` (delicate) is set.

The server's own address does not migrate: apart from the move to its preferred address, QUIC lets only the client change
address (RFC 9000 section 9). A connection keeps the server address it was opened on for its whole life. When that address
leaves the host (a renumbered container, a floating IP that moved) the connection ends by its idle timeout, also when the
client's packets still arrive at another address of the host, and the client connects anew. The refused datagrams show in
`stats.datagramsDroppedSocket` and in the log ([Reply addresses](deployment.md#reply-addresses)).

A client moves on its own with a second socket:

```kotlin
val change = connection.migrate(DatagramIo.open(InetSocketAddress("0.0.0.0", 0)))   // addPath + probe + switchTo
println("now on ${change.new.localAddress} (${change.reason})")
```

`addPath(io)` opens a path through another socket, `probe()` validates it with a `PATH_CHALLENGE` (and re-validates a path
already validated; a `probe()` within a PTO of the path's last `PATH_CHALLENGE`, on a client or a server, waits for that
PTO before its first one, RFC 9000 section 8.2.1, and its validation timeout runs from that challenge), `switchTo()` moves the connection, `close()` forgets the path and closes its socket on the loop (on the active path it
throws `IllegalStateException` and changes nothing). `migrate` does the
three in a row and throws `PathValidationException` (an `IllegalStateException`, "path validation failed") when the new
socket never hears back, leaving the connection where it was. A `migrate` or `rebind` cancelled before the switch (a
`withTimeout` shorter than the validation) leaves it there too and closes the new path and its socket.

Moves in quick succession: a server may refuse a migration it does not permit (RFC 9000 section 9.3), and one that
limits the rate of new client addresses refuses moves made faster than that. A Kuicksilver server permits three new
addresses at once while the old path still carries traffic (a fourth once it has been quiet for a PTO), then one per
second. `migrate` then fails with `PathFailureReason.ValidationTimeout` as if the new network could not reach the
server, the connection stays on the path it was on, and the same move retried succeeds within one to two seconds.
Addresses "SHOULD only be changed infrequently" (section 9.5): a client that moves on every network event should
coalesce them.

Migration timing: a probe on a new path must carry a connection ID of the server that no other path used, so an
observer cannot link the two networks (RFC 9000 section 9.5). The server issues its spare IDs, up to the client's
`active_connection_id_limit` (default 4), in its first 1-RTT flight (section 5.1.1), so they normally arrive with the
handshake. If the network changes before they did (a lost datagram, a peer that issues late), `probe()` does not
reuse the active path's ID: it waits up to three times the larger of the PTO and a new path's PTO (about 3 s) for a `NEW_CONNECTION_ID`, probes as soon as
one arrives, and otherwise fails with `PathFailureReason.NoSpareConnectionId` (`PathEvent.Failed.reason`,
`PathValidationException.reason`) rather than as a silent path. Migrating right after `connect()` therefore needs no
wait of its own. On a server, `probe()` of the active path while it waits for a connection ID of the client's (after a
failed validation it fell back from with no unused ID left for the old address) waits the same way and then returns
false with that reason; the path stays validated and active. If the connection moves off that path meanwhile, the probe
goes out from there with the path's own ID, and the path's `state` goes to Validating. A server's own validation of a
path with no ID to send with (the section 9.3.3 re-validation of an address the client left, or a client's new
address) reports `Failed` with that reason too, after the same wait, unless an ID becomes usable there first. A
server's validation of a client address that sent too little for even one `PATH_CHALLENGE` (RFC 9000 section 8.1: no
more than three times what it received) reports `Failed` with `PathFailureReason.AntiAmplificationLimit` after the
validation timeout; a challenge that leaves later, once the address sent more (at any time within that timeout), starts
the validation's period. The period is three times the larger of the current PTO and a new path's, so it grows with a
PTO that grows during the validation, up to a cap of three times the period at the first challenge (at least 9.2 s,
about 156 s with the largest `max_ack_delay` a peer may send). `paths` lists the live paths (the first is the one the connection started on), `activePath` is the one it sends on now,
and `pathEvents` reports `Validated`, `Failed` and `Changed`, for
the peer's moves too, and `SocketLost` when the system took a path's socket away (see
[Suspended apps and lost sockets](#suspended-apps-and-lost-sockets)). Migration needs a confirmed handshake and a server that did not advertise `disable_active_migration`;
when the active path fails validation and no other validated path remains, the connection closes with
`ConnectionLost.NoViablePath`.

## Network changes

A phone moves between Wi-Fi and cellular; the connection can follow it instead of dying with the old network.
`NetworkMigrator` (experimental) watches a `Flow` of the platform's network handles and migrates a client connection
whenever the network changes:

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val migrator = NetworkMigrator(connection, networks, { DatagramIo.open(InetSocketAddress("0.0.0.0", 0)) }, scope)
val log = scope.launch { migrator.events.collect { println("network: $it") } }
migrator.start()
```

The first network the flow reports is the one the connection is on already. Each different network gets a socket from
`openIo` and a `migrate` (new path, `PATH_CHALLENGE`, switch); on success the previous path and its socket are closed and
`events` reports `MigrationEvent.Migrated(old, new, path)`. When the new network never answers, `openIo` throws or the
server advertised `disable_active_migration` (RFC 9000 section 18.2), the new socket is closed, the connection stays
where it was and `events` reports `Failed(network, cause)`. When the cause is a `PathValidationException` with
`NoSpareConnectionId` (the network changed before the server's spare connection IDs arrived and none came in time),
the migrator tries the same network again as soon as one arrives, unless the network changed meanwhile. A `null` means no network: `NetworkLost` is reported and the
migrator waits; the connection is not closed (its idle timeout decides), and if the same network comes back nothing
moves, unless the connection's socket was [lost](#suspended-apps-and-lost-sockets) meanwhile. Repeated values are ignored, and a change during a migration supersedes it: the unfinished path is closed and
nothing is reported for it (`openIo` itself is not cancelled, so keep it short: the socket it returns is closed). The
path closed after a migration is the one the connection was really on, also when it moved since (a fallback, the peer).
`network` is the network the connection is on as far as the migrator knows. `close()` (thread-safe, like `start()`)
stops following: a migration that has not switched yet is abandoned and its path and socket closed, one already
switching completes and reports `Migrated`; the connection stays open. The migrator also stops when the connection
ends, without a `Failed` for the migration it cut short. If the network flow throws, `SourceFailed(cause)` is the last
event and the migrator stops; the exception never reaches `scope`. Only a client migrates (RFC 9000 section 9): a
server connection is refused with `IllegalArgumentException`.

On Android, `followDefaultNetwork` does the wiring (API 24+):

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val cm = context.applicationContext.getSystemService(ConnectivityManager::class.java)
val migrator = connection.followDefaultNetwork(cm, lifecycleScope)   // started; migrator.close() stops it
lifecycleScope.launch { migrator.events.collect { Log.i("quic", "$it") } }
```

It feeds `ConnectivityManager.registerDefaultNetworkCallback` into a started `NetworkMigrator` (`cm.defaultNetworks()`
is the flow alone). All migrators of one `ConnectivityManager` share a single callback, registered with the first and
unregistered after the last, because Android refuses more than about 100 callbacks per app (`TooManyRequestsException`,
reported as `SourceFailed`). It opens each new socket with
`DatagramIo.open(local, network, prefer)`, which binds it to that network with `Network.bindSocket` before it carries a
datagram: the portable socket before `bind`, the accelerated one through a duplicate of its descriptor that is closed
again. The default network at the call is taken as the one the connection is on (a socket that is not bound to a
network follows the default one). The AAR declares `ACCESS_NETWORK_STATE`, which the callback needs; nothing else is
added to the manifest. What stays with the app: the callback only fires while the process runs, so a connection in a
background process that Android froze or killed moves (or is lost) when the app is back; Doze and app standby cut
network access whatever the default network is; and a server that advertised `disable_active_migration` is never moved
(`Failed` events), so the app reconnects instead. As in Chromium's QUIC session pool, losing the network does not close
the connection: if no network returns within the idle timeout, the connection closes as usual.

On iOS and macOS, `followDefaultNetwork(scope)` does the same with the Network framework:

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
val migrator = connection.followDefaultNetwork(scope)   // started; migrator.close() stops it
scope.launch { migrator.events.collect { println("quic: $it") } }
```

`nwPathUpdates()` is the flow alone: one `NWPathMonitor` (C API, on its own dispatch queue) per process, started with the
first collector and cancelled after the last, reporting an `NwPathKey` for a satisfied path (the preferred interface's
index and kind, `Wifi`, `Cellular`, `Wired`, `Loopback` or `Other`) and `null` while the path is not satisfied; a path
update that keeps the interface (a new address, a DNS change) is not a new network. Each new socket comes from
`DatagramIo.open(local, interfaceIndex, prefer)`, which sets `IP_BOUND_IF` (`IPV6_BOUND_IF` for an IPv6 address) on the
accelerated socket before it carries a datagram, so the connection leaves through the new interface even before the system
prefers it. The portable socket cannot be bound: when the accelerated one is refused it is unbound and follows the default
route. No entitlement or `Info.plist` key is needed for a client; a server on the local network needs
`NSLocalNetworkUsageDescription`.

### Suspended apps and lost sockets

iOS reclaims the sockets of an app it suspends: back in the foreground, `sendmsg` and `recvmsg` fail with `ENOTCONN`,
`EBADF`, `EPIPE` or `ENOTSOCK`, and an interface that went away answers `ENETDOWN`, `ENETUNREACH` or `EHOSTUNREACH`. Both transports
(the accelerated `ksl` socket and the portable `ktor-network` one) turn these errors into `SocketDefunctException`; a custom
`DatagramIo` throws it for the same conditions. The endpoint loop then stops reading and writing that socket, without
retrying it in a loop, and every connection reports `PathEvent.SocketLost(path, cause)` for its paths on it; the
connection is not closed. Recovery is a move to a fresh socket:

```kotlin
@file:OptIn(ExperimentalKuicksilverApi::class)   // experimental API (at the top of the file)
connection.pathEvents.collect { e ->
    if (e is PathEvent.SocketLost && e.path.id == connection.activePath?.id) connection.rebind()
}
```

`rebind(local, prefer)` opens `DatagramIo.open` on the wildcard address of the peer's family (the loopback address of its family for a peer on `127.0.0.0/8` or `::1`), `migrate`s there (the new path
is validated first) and closes the path it left. Like any migration it needs an unused connection ID of the server (RFC
9000 section 9.5), which arrives within a round trip after the handshake: the probe waits for one, and if none comes in
time the move fails with `PathValidationException` (`PathFailureReason.NoSpareConnectionId`) and the connection stays
where it was. A `NetworkMigrator` (and so `followDefaultNetwork`) does this on its own when the active path's socket is
lost, on the current network or, without one, on the next (the same one included), reported as `Migrated` with
`old == new` when the network is the same, and tries again once a spare ID arrives. A socket lost while the migrator is
moving to another network leaves that move going. Until a
move, the connection's idle timeout runs: a suspension longer than the idle timeout (and than the server's) ends the
connection as usual, so an app that returns after minutes reconnects, ideally with 0-RTT. A client endpoint whose own
socket was lost keeps its connections for the move but refuses `connect` at once with `SocketDefunctException`: bind a
new endpoint. A server endpoint's own socket is the exception: its clients address that port, so a lost server socket
ends the endpoint as before. iOS gives a suspended app no CPU, so nothing runs during the suspension;
`beginBackgroundTask` buys about 30 seconds to finish a transfer, and only the foreground can serve.

## Glitch protection

Every connection carries a token bucket (1000 tokens, 33 back per second) that pays for work the peer makes us do
without moving anything forward: a `NEW_CONNECTION_ID` for a sequence
number we already hold, a `RETIRE_CONNECTION_ID` for an ID that is already retired (one for a sequence number we never issued is a
`PROTOCOL_VIOLATION`) or one that retires more than twice the IDs we keep issued within 3 PTO (its replacement then waits
until an earlier retired ID stops routing), a PING flood and a flood of blocked reports or of limits that rise by little or nothing. A 1-RTT packet with nothing but PING,
ACK and PADDING frames is free twice in 25 ms, counted from the first (the two probes of a PTO, keep-alives), and once for
each ack-eliciting packet of ours the peer has acknowledged, of which up to 64 unused ones are kept (a receiver that only
sends ACKs adds a PING to some of them, RFC 9000 section 13.2.4: quic-go to every 20th, and at a high rate many of those fall
into one RTT). An ACK that acknowledges nothing new, only our own ACKs, or a packet we had declared lost does not make a PING
free. A QUIC packet padded to 1200 bytes or more probes the path, for its MTU or for more bandwidth: 16,384 of them are free at
once and 4096 a second. Flow-control frames have an allowance together: `DATA_BLOCKED`,
`STREAM_DATA_BLOCKED`, `STREAMS_BLOCKED`, `MAX_STREAMS`, and a `MAX_DATA` or `MAX_STREAM_DATA` that raises its limit by less
than 1024 bytes or not at all, which is also what a retransmitted or reordered one looks like. Free are 16,384 at once and 4096 a
second; one for each stream either side opened, each `STREAM` frame of ours with 1024 new bytes or the end of a message and each limit we raised (quic-go
sends a `MAX_STREAMS` for every stream that closes), of which up to 16,384 unused ones are kept, or as many as streams are open; and three in a packet that
also carries new stream data or acknowledges something new. A 1-RTT packet that fails to decrypt is discarded silently and spends nothing: anyone who has seen a connection ID
can forge such packets (RFC 9000 section 12.2). A `DATA_BLOCKED`,
`STREAM_DATA_BLOCKED` or `STREAMS_BLOCKED` below the limit we granted is answered with the current `MAX_DATA` / `MAX_STREAM_DATA` /
`MAX_STREAMS` at once, but not again within an RTT, whatever limit it names (for `STREAMS_BLOCKED`, unless our limit grew since);
quiche reports `DATA_BLOCKED` in almost every packet of a download, about a thousand times in two seconds. An empty
bucket closes the connection with `PROTOCOL_VIOLATION` and the reason `excessive peer activity (0x10=…)`, listing the frame types that spent the tokens; `closed` then
completes with `ConnectionLost.TransportClosed(code = 0x0a)`. Honest peers never spend: retransmitted data,
keep-alive PINGs, PINGs beside acknowledgements and real flow-control updates cost nothing, and `stats.glitchTokensSpent` stays at zero through a
lossy transfer. Set `expert { glitchProtection = false }` (delicate) in `quicConfig { }` to turn it off for a connection.

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
