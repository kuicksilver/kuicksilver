// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.bench

import io.kuicksilver.annotations.InternalKuicksilverApi
import io.kuicksilver.native.LeakRegistry
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * What one idle connection holds on the JVM heap, server side, as the memory benchmark's inventory counts it (everything the
 * connection reaches that another connection does not share): ceilings, so per-connection buffers made up front do not creep
 * back (P.5).
 */
@OptIn(InternalKuicksilverApi::class)
class IdleFootprintTest {
    private fun inventory(section: String, label: String): Long {
        val lines = ArrayList<String>()
        // as production runs: the leak sentinel off, whose tracking adds a completion handler per stream, session and
        // connection (a few hundred bytes per HTTP/3 connection that production never holds)
        val tracked = LeakRegistry.disable()
        try {
            runBlocking { MemoryBench.run(connections = 4, transferMiB = 1, only = setOf(section), out = { lines += it }) }
        } finally {
            if (tracked) LeakRegistry.enable(LeakRegistry.sitesKept) // as the sentinel's extension turned it on
        }
        val at = lines.indexOfFirst { it.startsWith("$label inventory:") }
        check(at >= 0) { "no $label inventory in the benchmark's output" }
        // the header and its rows (indented): what a failure's "see its inventory above" points at
        println(lines[at])
        lines.drop(at + 1).takeWhile { it.startsWith("  ") }.forEach(::println)
        return lines[at].substringAfter("inventory: ").substringBefore(" B").toLong()
    }

    /** An HTTP/3 connection that carried one request: its seven streams (control, QPACK, the request) and the datagram reader. */
    @Test fun anIdleHttp3ServerConnectionStaysUnderItsCeiling() {
        val bytes = inventory("http3", "http3 server connection")
        assertTrue(bytes <= HTTP3_CEILING, "an idle HTTP/3 server connection holds $bytes bytes (ceiling $HTTP3_CEILING); see its inventory above")
    }

    /** A QUIC server core after the handshake, no stream open (the benchmark's core section). */
    @Test fun anIdleQuicServerCoreStaysUnderItsCeiling() {
        val bytes = inventory("core", "server core")
        assertTrue(bytes <= CORE_CEILING, "an idle QUIC server core holds $bytes bytes (ceiling $CORE_CEILING); see its inventory above")
    }

    private companion object {
        // 79 752-80 064 measured (2026-12-31, JVM 21, macOS arm64, 7 runs of the whole bench suite): +560 B at the floor over
        // 2026-12-26, fields of the fixes since, not traced row by row; 32 B of them are the core's count of the datagrams that
        // HTTP/3 dropped. The bounds of the received datagrams took another 300 B or so while they were made up front; now the first stream
        // that takes datagrams makes them. The spread is the timing below. The ceiling goes up by 600 B, 536 B above the highest run.
        // 79 192-79 472 measured (2026-12-26, JVM 21, macOS arm64): the core's +184 B (CORE_CEILING) and the timing spread below.
        // The ceiling goes up by 400 B to 80 000, 528 B above the highest run.
        // 78 768-79 032 measured (2026-12-19, JVM 21, macOS arm64, 30 runs of the whole bench suite, 10 of them beside 14 busy
        // loops; records 0, 0, 2 in every run): about -1 300 B (the floor from 80 064), the session's drainers let go of a
        // reader when it ends. They kept ended readers until 64 piled up, so the inventory held the request's stream (1 288 B)
        // and the ended reader of the client's GREASE stream, less the completion handler each running reader now has (+288 B
        // for the three unidirectional ones). 81 752 on the macOS runner before (run 50514073382), over the ceiling: that
        // stream's input also held the server's STOP_SENDING H3_NO_ERROR cause with its stack trace (about 1.5 K), set when the
        // response completed before the request's FIN was read (RFC 9114 section 4.1), an order only a slow host meets. The
        // ceiling comes down by 1 008 B to 79 600: 568 B above the highest run, for the spread below (368 B), and a +1 K
        // regression fails even from the lowest run.
        // 80 064-80 432 measured (2026-12-19, JVM 21, macOS arm64, 12 runs, records 0, 0, 2 in every run): -128 B more, the
        // runtime's peer-address table starting with two slots instead of eight (-48) and the session's 21 test hooks one object
        // made by the first set (-80). What varies (368 B) is timing, row by row: the packet builder's writer still pointing at
        // the endpoint's last batch slot (152 B, 5 of 12 runs), the probe list's array after a PTO (56 B, 5 of 12), a boxed Long
        // in the session's uni-stream progress (24 B, 8 of 12), and once each the loss listener's and ECN's room not yet given
        // back (192 B) and the credit-due set of a writer still waiting (144 B).
        // 80 224-80 536 measured (2026-12-19, JVM 21, macOS arm64, 6 runs, records 0, 0, 2 in every run); 80 664 on the macOS
        // runner before, over the ceiling: the core's +48 B (CORE_CEILING) plus the runtime's record of the peer addresses as an
        // object of its own (PathRemotes, +24 B, with its two arrays as before) and the session's hook for a test of the
        // SETTINGS race (+8 B). The core's fix takes 80 B out of it; what varies (312 B) is timing, as below. The ceiling is
        // unchanged.
        // 78 000-78 560 measured (2026-11-26, JVM 21, macOS arm64, 15 runs after the qlog parameters left the core; 78 720
        // on the macOS runner with them, 78 536 without), records 0, 0, 2 in every run. The 78 000 floor is unchanged; what
        // varies (560 B) is timing, row by row: a stream ticker's receive segment (312 B: kotlinx's channel keeps a second
        // segment while its receive cursor lags a segment behind the sends), the packet builder's writer still pointing at
        // the endpoint's last batch slot (152 B, the slot's buffer views; the endpoint owns and reuses the slot, so no
        // connection memory), the probe list's array after a PTO (56 B), and a few continuations and deferreds (24 B each).
        // No new path from the hardening or WebTransport merges. Two records (1 488) plus that spread above 78 560 is
        // 80 608: the ceiling, raised by 608 B from 80 000, which left 1 440 B.
        // 78.00-78.41 K measured (2026-11-26, JVM 21, macOS arm64, 16 runs), the inventory taken once every space has given
        // back the records it does not keep idle (MemoryBench waits for it, and prints the records kept per space: 0, 0, 2
        // in every run). A space's sent-packet records were as many as it ever had in flight at once and stayed: 87.7 K on
        // the macOS runner (2026-11-25), 8 records pooled where runs here pooled 3 or 4 (744 B each with their frame
        // arrays), and after a large transfer one per packet of the window. A space empty for an idle period (three PTOs,
        // at least 1 s) now halves its spare records per period down to 2 (LossDetection.settleIdle), a discarded space
        // keeps none, and neither the acknowledged list nor the probe list holds a record past its use. What still varies
        // (410 B) is the control-frame queue and the session's waiters. The ceiling leaves 1.6 K, two records and that
        // spread, for the CI runner, which only the records set apart before; the modes below (an 8 KiB segment kept, 6 K
        // and more made up front) land well above it.
        // 81.2-85.7 K measured (2026-11-20, JVM 21, macOS arm64, 36 runs; 84.0-84.8 K in 29 of them). What varies between
        // runs is how many sent-packet records each number space keeps pooled for reuse (744 B each with their frame
        // arrays: 0 to 2 more) and the control-frame queue (160 B); the reset-tracking sets, which stayed allocated empty
        // after a stream reset (up to 912 B), are let go once empty now. The ceiling leaves one pooled record of room
        // above the highest run.
        // 84.1-84.4 K measured (2026-11-20, JVM 21, 8 runs; one 85.1 K, the reset-tracking maps of a stream reset in
        // flight; 84.5-85.3 K while the leak sentinel's completion handler per stream, session and connection was
        // counted, which production never holds: the inventory runs with the registry off now). 83.5-84.4 K measured
        // (2026-11-19, JVM 21; 84.7-85.4 K, 86.8 K on the macOS runner, while each request's STOP_SENDING watch,
        // started for the reset budget, waited for its stream's end and held the request until then; it ends with the
        // complete response now). 83.4 K measured (2026-11-16, JVM 21; 89.4 K while a critical stream's reader kept its
        // cancelled header deadline, a job with its cancellation's stack trace, for the connection's life). 82.1-82.8 K
        // measured (2026-11-15, JVM 21, 4 runs; 80.7-81.1 K before the streams' final sizes and stop watch and
        // WebTransport flow control, 88.5 K with their objects made up front: a Deferred and a flow pair per stream, an
        // exception with its stack trace for the half a unidirectional stream lacks, the WebTransport queues and
        // limiter per connection; now made by their first user). 78.6-79.6 K measured (2026-11-06, JVM 21, 12 runs).
        // Before, in about a third of the runs, 88.6-89.4 K: the HTTP/3 accept loop's coroutine frame still held the
        // last request stream and its 8 KiB input segment when that request had arrived while the loop waited
        // (docs/benchmarks.md, "Memory"); this ceiling catches that mode coming back. 88-104 K with 4 KiB reassembly
        // windows, 292 K with per-stream staging arrays
        const val HTTP3_CEILING = 80_600L
        // 34 128 measured (2026-12-26, JVM 21, macOS arm64): +184 B over 33 944, state of fixes. Each of the four crypto SendStreams
        // (+32) and the stream manager (+16) keep when they last moved, which tells a stalled upload from one that waits its turn; the
        // core has the flags of a told end and of an awaited trust commit (+8); the rest (+128) is in rows too small for the list:
        // the parser that checks a client's first TLS messages and the pacer's flag and burst limit, which is made by its first
        // use. The ceiling goes up by 180 B, the same 52 B above what is measured.
        // 33 944 measured (2026-12-23, JVM 21, macOS arm64): +96 B over 33 848, state of fixes. The bound on the memory of all
        // send buffers: each crypto SendStream knows the budget it counts in (+32 for the four) and the connection has that
        // budget (+32); the stream manager's marks for STREAMS_BLOCKED sent at once and again (+16); the rest (+16) is spread
        // over rows too small for the list. The ceiling goes up by 100 B, the same 52 to 56 B above what is measured.
        // 33 848 measured (2026-12-19, JVM 21, every run): -80 B from 33 928, over the ceiling here and on the macOS runner. The
        // path-validation and migration fixes since 2026-12-02 made 216 B of fields up front: the core's state of a server's gate
        // for new client addresses (its refusal count and reason, the path made beside four and its cutoff, the budget, the path
        // made and the active path then) and four test hooks (+72), the path's first challenge time and timeout, probe wait,
        // owed-response counts and poll marks, address epoch and first sight (+48), the receiver's packet number, datagram credit
        // and replay state (+32), the loss grouping's arrays as nine fields (+32, less 168 B of arrays no longer made up front),
        // the retired controllers' list and a scan count (+16), the builder's poll sequence and the loss listener's prior count
        // (+16): +48 B net over 33 880 on main. The gate's state is now one PathGate made by the first packet from a new client
        // address and the test hooks one object made by the first hook set (-48), the grouping one LossGrouping made by the first
        // detection that loses packets (-32).
        // 33 864 measured (2026-12-02, JVM 21, every run): +120 B over 33 744, fields of three fixes: the write that takes no
        // byte past the peer's credit (its scheduling group, turn and refusal marks on each of the four crypto SendStreams,
        // +96; the manager's unsent count and set fields, +16, less the ArrayList of refused writers it replaced, -24),
        // the draining period that frees the keys at once (the core's TLS facts kept past the release, +24) and the
        // closing period's PTO and lateness (+8). 34 072 here and on the macOS runner while the two refused-writer sets and
        // the scheduling-group map were made up front (+208), now by their first entry and let go once empty.
        // 33 744 measured again (2026-11-26, JVM 21, every run): the local transport parameters a qlog trace logs with the
        // peer's (quic-events-04 section 5.3) wait in the trace (QlogWriter.pendingLocalTp), which an untraced core lacks.
        // 33 928 on the macOS runner and here while the core held them, a TransportParameters and its version array
        // (+176) and the core's field (+8), for the life of every connection, traced or not; 33 752 with the field kept
        // empty without a trace.
        // 33 744 measured (2026-11-26, JVM 21, every run): -2 320 B, three sent-packet records fewer (the Initial and
        // Handshake spaces, discarded, keep none; the acknowledged list let go of the one it still referenced: -2 232)
        // and each space's pool an array of 4 instead of an ArrayList of 10 (-144), less the idle mark and the
        // allocation count per space (+48) and the lists' peak (+8).
        // 36 064 measured (2026-11-20, JVM 21, every run): +144 B over 35 920 on main, the state of four 0.3.0
        // features, each a field or two per connection: DPLPMTUD's datagram size and sequence per sent packet (RFC 8899
        // section 4.3, black-hole detection by datagram; 4 pooled and acknowledged packets, +64) and the builder's
        // packets of the datagram in flight (+48: an array, 24 B less than the ArrayList it was); the client CID
        // credited to each path (+16, path diagnostics); the reassembly allocation budget (RangeBudget.bytes and
        // maxBytes, +32, picoquic #2333 class); ECH's session state (+8) and the core's flags (+8: the client's fixed
        // version, the flight before ech_required, the initial datagram size applied); less 32 B of empty crypto
        // windows now shared. 36 088 before the array. 35 912 measured (2026-11-16, JVM 21; 36 552 with the reset and
        // credit-hold sets, the socket capability map and two address arrays per peer connection ID made up front, now
        // by their first entry). 35 776 measured (2026-11-15, JVM 21; 35 864 with the 0-RTT hold's queue and set made
        // up front, now by the first hold). 35 552 measured (2026-11-11, JVM 21): the 0.3.0 RFC 9000/9002 state a
        // connection keeps from the start (its own IDs for removal by key, per-path ECN and persistent-congestion
        // marks, the 0-RTT packet range); 35 104 before (2026-11-06), 36 160 with the DATAGRAM ring made up front
        const val CORE_CEILING = 34_180L
    }
}
