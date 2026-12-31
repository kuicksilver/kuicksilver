# QUIC reliable reset and datagrams

Part of [QUIC with Kuicksilver](quic.md).

## Reliable stream reset (experimental)

`quicConfig { expert { resetStreamAt = true } }` advertises `reset_stream_at` (draft-ietf-quic-reliable-stream-reset). When the peer
advertised it too, `QuicStream.resetAt(code, reliableSize)` abandons a stream like `reset` but keeps delivering its first
`reliableSize` bytes, retransmitting them as needed; the peer reads them and then fails with the reset. Only bytes
already flushed to the stream count (a larger size is cut to them). Without the peer's parameter `resetAt` is a plain
`reset`, and the prefix may be lost. The frame waits until every reliable byte was sent once, so its final size stays
within the peer's flow control (draft-11 section 4): with little credit the reset reaches the peer later, after the
reliable bytes. Both codepoints of the parameter are sent and accepted, 0x1d and the unregistered one of earlier drafts, as quic-go does.
A server that accepts 0-RTT but drops a remembered `reset_stream_at` is treated like one that lowers a limit
(PROTOCOL_VIOLATION). Once RESET_STREAM_AT is in play on a stream, a later reset with another error code is STREAM_STATE_ERROR. A peer that sends RESET_STREAM_AT without our parameter, or with a reliable size
above its final size, closes the connection with FRAME_ENCODING_ERROR. `QuicConnection.resetStreamAtEnabled` tells
whether both sides advertised the parameter. WebTransport uses it to keep a stream's header.

### Final sizes (experimental)

`QuicStream.sentFinalSize` and `QuicStream.receivedFinalSize` are `Deferred<Long>` values that complete with the final
size of each half of a stream (RFC 9000 section 4.5), the flow-control credit it used as both sides count it. The
sending half's size is known once its reset is queued (`reset`, the reset that answers the peer's STOP_SENDING, or
`resetAt` once its frame goes out) or once its FIN first went out; the receiving half's as soon as the peer's FIN,
RESET_STREAM or RESET_STREAM_AT arrives, also when the bytes were never read or after `stopSending`. A protocol that
counts data across streams, such as WebTransport flow control (draft-ietf-webtrans-http3-17 section 5.4), needs it for a
stream that was reset. The size counts every byte of the stream, an application's own header too: WebTransport
subtracts its stream header itself. A stream sent in 0-RTT reports its size only after the server accepted the early
data; a rejection fails both with `QuicException.StreamError.EarlyDataRejected`, a lost connection with its
`ConnectionLost`, and a half the stream does not have at once with IllegalStateException. Every caller gets the same
`Deferred`: await it, never cancel it. In the sans-IO core the same moments raise `ConnectionEvent.StreamFinalSize`,
once per half.

`QuicStream.receivedOffset` is a `StateFlow<Long>` of the highest offset of the peer's half received so far, read or
not and in order or not, and then its final size: what QUIC flow control counts (RFC 9000 section 4.1), so a protocol
with limits of its own across streams can check bytes nobody has read yet.

`QuicStream.sendReleased` is the sending counterpart: a `StateFlow<Long>` of the bytes of our half the connection's send
buffer (`flowControl { maxSendBuffer }`, shared by every stream) has let go of, acknowledged by the peer or dropped by a reset, and all
of them once the stream retired or the connection ended. The bytes written minus these are what the stream holds of the
shared buffer: a write takes no byte beyond the peer's credit for the stream or the connection, so a stream the peer
never reads keeps at most what its window let out until it is acknowledged, and a protocol multiplexing users
that do not trust each other over one connection (WebTransport sessions) can cap each user's share with it. It is kept
up to date from its first read on, which catches up with what was released before.

## Datagrams (RFC 9221)

Both sides advertise `max_datagram_frame_size` (65 535 by default; `datagrams { maxFrameSize = null }` turns the extension off and
rejects DATAGRAM frames). On the sans-IO core, `maxDatagramPayload` says how many bytes fit one frame for the current
peer and MTU, less 32 bytes kept for a short ACK next to a full-size datagram (0 when the peer does not support datagrams); a `DatagramSender` set on the core is asked for frames while
each 0-RTT or 1-RTT packet is built with an open congestion window, and learns through `onAcked` / `onLost` what became of each
id — datagrams are never retransmitted. Received payloads wait in a queue of 128 (`datagrams { receiveQueue }`); when it is
full the oldest is dropped and counted in `stats.datagramsDropped` (which also counts received UDP datagrams the connection
discarded unprocessed: from an unknown server address, a late Initial, a full undecryptable-packet buffer). The core raises `DatagramsReadable` and hands them out
with `readDatagram`.

On a `QuicConnection`:

```kotlin
connection.sendDatagram(reading, DatagramPolicy.LatestWins(key = "temperature"))   // replaces a queued reading of the same key
when (val r = connection.trySendDatagram(frame, DatagramPolicy.Reject)) { DatagramSendResult.QueueFull -> dropFrame(); DatagramSendResult.Closed -> stop(); else -> {} }
peer.datagrams.collect { d -> handle(d.data) }   // on the receiving end (the other connection of the pair)
```

`sendDatagram` copies the payload into the loop's send queue of 32 datagrams / 1 MiB (`datagrams { sendQueue,
sendQueueBytes }`). `DropOldest` (the default) and `LatestWins` never wait: a full queue drops its oldest entry, or
the entry with the same key. The hand-over to the loop is bounded too (at most another `sendQueue` datagrams), so
a burst that outruns the loop drops its oldest datagrams even on an idle network; send a burst you cannot lose under
`Reject`. `stats.datagramsDroppedSend` counts every datagram dropped on this side once, wherever it was: in the hand-over,
in the queue, replaced under its key, grown too large for the path, or left by an HTTP/3 stream whose send side ended. `Reject` makes `trySendDatagram` answer
`QueueFull` and `sendDatagram` suspend until room returns; what it accepted is never dropped for room, also not by a flood
under the other policies, as it has room of its own (as much again; HTTP/3 gives each stream so much, and all of them
together at most four times that). Waiting callers are served in order; the wait ends with an
exception when the connection ends, the datagram no longer fits or the caller is cancelled, and nothing was sent
then. `trySendDatagram` never enters the loop and allocates only the copy plus a small wrapper. A payload above
`maxDatagramSize` (a `StateFlow`, following the path MTU) gives `TooLarge` / `DatagramTooLarge`; without datagram support
on either side you get `Unsupported` / `DatagramUnsupported`. `datagrams` reads the core's 128-entry queue directly, so
what nobody collected in time is dropped there and counted in `stats.datagramsDropped` (beside the UDP datagrams the
connection discarded unprocessed). HTTP/3 reads that queue at once and keeps a queue of the same length for each stream, whose
drops count there too. Datagrams go ahead of stream data; *experimental*: `sendDatagram(data, policy,
priority)` and `trySendDatagram(data, policy, priority)` schedule one by RFC 9218 urgency instead, so it does not go
ahead of strictly more urgent streams' data (the sans-IO hook is `DatagramSender.nextUrgency`). The urgency is strict
both ways: more urgent bulk streams hold such datagrams back, and the datagrams go ahead of streams of the same or a
lower urgency, so a flood of them starves those. The send queue keeps one FIFO per urgency: a datagram never waits
behind a less urgent one, and datagrams of one urgency leave in the order they were queued (all RFC 9221 asks). HTTP/3
sends every HTTP datagram at its request stream's priority this way (WebTransport, draft-ietf-webtrans-http3-17
section 3.4).

---

Kuicksilver 0.3.0-SNAPSHOT documentation. All pages: [index.md](index.md).
