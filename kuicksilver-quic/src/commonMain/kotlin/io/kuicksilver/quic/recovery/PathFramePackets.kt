// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic.recovery

import io.kuicksilver.quic.CongestionController

/**
 * How many stored packets carry a PATH_CHALLENGE or PATH_RESPONSE, by the controller that counted them ([SentPacket.cc]). By
 * controller, not by path: a NAT rebinding moves the controller to the new path, and its window with it. A scan: at most eight
 * controllers are referenced at all (`ConnectionCore.settleRetired`).
 */
internal class PathFramePackets {
    private var ccs = arrayOfNulls<CongestionController>(2)
    private var counts = IntArray(2)
    private var size = 0

    /** Over all controllers. */
    var total = 0
        private set

    val isEmpty: Boolean get() = size == 0

    fun count(cc: CongestionController?): Int {
        val i = indexOf(cc)
        return if (i < 0) 0 else counts[i]
    }

    fun add(cc: CongestionController?) {
        var i = indexOf(cc)
        if (i < 0) {
            if (size == ccs.size) {
                ccs = ccs.copyOf(size * 2)
                counts = counts.copyOf(size * 2)
            }
            i = size++
            ccs[i] = cc
            counts[i] = 0
        }
        counts[i]++
        total++
    }

    /** One packet of [cc] left the sent history; the last one takes its controller's entry along. */
    fun remove(cc: CongestionController?) {
        val i = indexOf(cc)
        if (i < 0) return
        total--
        if (--counts[i] > 0) return
        size--
        ccs[i] = ccs[size]
        counts[i] = counts[size]
        ccs[size] = null
    }

    private fun indexOf(cc: CongestionController?): Int {
        for (i in 0 until size) if (ccs[i] === cc) return i
        return -1
    }
}
