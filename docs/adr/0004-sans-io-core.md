# ADR-0004. The QUIC core is sans-IO

Date: 2026-10-02. Status: accepted (approved by the owner 2026-10-02).

## Context

The QUIC transport is hard to test: loss, timers, migration. quinn-proto and quiche showed that a pure state machine without I/O gives deterministic tests and reuse.

## Decision

`ConnectionCore` is a pure state machine: `handleDatagram(bytes, from, ecn, now)`, `poll(out, now)`, `nextTimeout()`, `onTimeout(now)`, `nextEvent()`. Clocks, randomness and I/O are outside. The coroutine API (`QuicConnection`) is a thin wrapper over the core. Both levels are public.

## Consequences

- A deterministic network simulator with a seed; fuzzing of the state machine; identical behaviour on every platform.
- Consumers with their own loop (for example, a real-time protocol with its own scheduler) get a low-level API.
- The price: the discipline "not a single `suspend` and not a single socket inside the core", enforced by review and an architecture test.

## Implementation (2026-10-02)

`ConnectionCore` (one connection) and `EndpointCore` (routing by DCID, Version Negotiation, accepting new connections before `accept()`) implement the decision as is: `handleDatagram`/`poll`/`nextTimeout`/`onTimeout`/`nextEvent`, with no `suspend` and no I/O of their own. The random source is a parameter too (tests pass a seeded one); its default is a stream of OpenSSL's `RAND_bytes` (`KslRandom`), never `kotlin.random.Random`, since connection IDs, PATH_CHALLENGE data and skipped packet numbers must not be predictable, and `tools/check/guide-sync.sh` refuses a guide sample that passes one. The rule is checked by two scripts, both dependencies of the `check` task of the `kuicksilver-quic` module:

- `tools/check/sans-io.sh` (task `checkQuicArchitecture`) greps the packages `io.kuicksilver.quic.{wire,crypto,recovery,flow,stream,core,endpoint}` and the core's files in the root package (`ConnectionCore.kt`, `EndpointCore.kt`, `EndpointCore.admission.kt`, the congestion controllers, `ConnectionEvent.kt`, `TransportError.kt`, `TimeMark.kt`; `tools/check/sans-io-test.sh` holds its negative controls) for `suspend`, `kotlinx.coroutines`, socket imports `io.ktor.network.{selector,sockets.(aSocket|Socket|Datagram|Connected|Bound|Server|TcpSocket|UDPSocket)}`, `TimeSource`, `Random.Default`, `Clock.System`.
- `tools/check/quic-imports.sh` checks the layer rule: from `kuicksilver-native`, main source sets (`*Main`, not tests) may import only `PacketBuffer` (+ `of`, `toByteArray`), annotations, `LeakRegistry` (the leak sentinel's bookkeeping of the runtime's owners, pure Kotlin with no native call, used outside the sans-IO packages; docs/process.md, "The leak sentinel") and `SpinLock` (the library's one lock for short sections of common code, pure Kotlin as well).

The only approved deviation: `io.ktor.network.sockets.InetSocketAddress` is allowed in the same packages as a pure value type (the peer address), although the `io.ktor.network.sockets` package is otherwise banned — the socket itself and its methods (`connect`, `bind`, `receive`, `send`) do not enter the core. `NullTlsSession` moved to the root package `io.kuicksilver.quic` (the change "keep the scripted TLS session out of the sans-IO packages"): its `verifyPeer` is `suspend` by the original TLS contract, so it cannot live inside the checked sans-IO packages.

## Implementation (2026-10-08): several loops and dirty connections

- `EndpointCore` keeps a list of "dirty" connections (`dirtyConnections`/`markDirty`/`clearDirty`): a datagram, a timer, an application command or creation marks a connection, and `EndpointLoop.flush` visits only those; the loop's timers are a binary heap keyed by `nextTimeoutOrNever()` (`runtime/TimerHeap.kt`, the key and the index are stored in `ConnectionCore`), updated for dirty connections after a flush. Neither the flush nor the timer costs O(connections) per datagram any more.
- `LoopGroup` (`runtime/LoopGroup.kt`) is N `EndpointLoop`s on one port via `KslDatagramIo.open(reusePort = true)`; each has its own `EndpointCore(loopIndex)` (its own Retry and reset keys), the CID routing byte = the loop index (`ByteRoute` in `endpoint/CidRoute.kt`; with a QUIC-LB `loadBalancer`, `QuicLbRoute`: the loop an ID hashes to under a group SipHash key). `EndpointCore.ownerLoop(data, length)` asks the route for the owner of a DCID in our format (−1 for Initial, VN, Retry, a client endpoint and a foreign format); a loop that does not find the connection locally copies the datagram into the owner's channel (`forwarded`, 1024 entries, overflow is a loss, the peer retransmits). An Initial is always accepted where it lands: the kernel hashes the flow by 4-tuple, forwarding is needed only after a rebind.
- Verification: `EndpointCoreTest.ownerLoopFromRoutingByte/cidRoutingByteIsLoopIndex/flushVisitsOnlyDirtyConnections`, `TimerHeapTest` (exhaustive search against a model — caught a heap removal bug that could keep a PTO timer from firing), `MultiLoopTest` (Linux: 4 loops × 100 connections × 1 MiB, forwarding to the owner without reset, rejecting `loops > 1` without the accelerated transport). The four-loop test also exposed a race in `ksl_udp`: send and receive shared one scratch buffer — the socket now has two (`udp_concurrent_send_recv_same_socket`).

## Implementation (2026-12-26): the contract of a caller's own loop

- Every question the handshake asks outside the loop is an event with an answer: `VerifyRequested`/`resumeVerify`, `SniRequested`/`resumeSni`, `TrustCommitRequested`/`resumeTrustCommit`. The last one stands between a finished handshake and `HandshakeCompleted` when a `TrustConfig.Tofu` first contact has a key to store. The handshake deadline runs until it is answered: a driver that does not know the event gets a connection that ends with a named timeout, not one that looks trusted and remembers nothing. Only a commit that succeeded answers it: `trustCommitPending` stays true after a store that failed, a cancelled call or a mismatch, and `resumeTrustCommit(null)` throws then. `openStream` and `writeStream` throw until the answer, so no data of the application goes to a server whose key may yet be refused. The events carry `QuicTlsDecisions`, not the whole `QuicTlsSession`.
- `ConnectionCore.release()` frees the TLS session, the keys and untaken tickets in any state; `EndpointCore.remove` and `close` call it.
- `connections()` and `dirtyConnections` are copies. The coroutine runtime reads the live lists inside the module.
- After `Closed` was taken from `nextEvent`, a call that cannot do what it is asked throws; before that it does nothing, since a handler may still be working through the events queued ahead of it. A stream the end cut off never reads as -1, which would pass for its FIN.
- Verification: `OwnLoopContractTest`, `ReleaseTest`, `TrustCommitTest`, `ThrowingCallbackTest`, and `OwnLoopGuideSamplesTest`, which runs the guide's two loops over loopback UDP as they are printed.
