// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.quic

import io.kuicksilver.annotations.ExperimentalKuicksilverApi
import kotlin.math.cbrt
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds

/**
 * CUBIC congestion control (RFC 9438) with HyStart++ (RFC 9406), the default controller. Byte arithmetic throughout:
 * C = 0.4, beta = 0.7, fast convergence, and the Reno-friendly region (alpha = 3(1 - beta)/(1 + beta)) so a short-RTT
 * flow never grows slower than Reno. The initial slow start ends by HyStart++ (an RTT increase enters Conservative Slow
 * Start, five CSS rounds end slow start, an RTT drop returns to slow start) or by the first congestion event; a later slow
 * start (after persistent congestion) is plain slow start up to the ssthresh the loss set (RFC 9406 section 4.3). Pacing
 * and the send quantum are those of [NewReno]. Nothing here allocates after construction.
 */
@OptIn(ExperimentalKuicksilverApi::class)
public class Cubic(
    maxDatagramSize: Int = 1200,
    private val hystart: Boolean = true,
) : CongestionController {
    private var mss: Int = maxDatagramSize
    private var minWindow: Long = 2L * maxDatagramSize
    override var cwnd: Long = initialWindow(maxDatagramSize)
        private set
    override var bytesInFlight: Long = 0
        private set

    /** Slow start threshold; infinite until slow start ends. */
    public var ssthresh: Long = Long.MAX_VALUE
        private set

    /** The window at the last congestion event (after fast convergence), the plateau the cubic curve returns to. */
    public var wMax: Long = 0
        private set
    private var k: Double = 0.0 // seconds from the epoch start to W_max
    private var epochStart: TimeMark = TimeMark.NEVER
    private var wEst: Double = 0.0 // Reno-friendly estimate (bytes)
    private var alpha: Double = ALPHA // alpha_cubic of the Reno-friendly estimate (section 4.3)
    private var cwndPrior: Long = 0 // the window just before the last reduction
    private var recoveryStart: TimeMark = TimeMark.NEVER
    private var lastSent: TimeMark = TimeMark(0)

    /**
     * RFC 9438 section 4.2: "The elapsed time t in Figure 1 MUST NOT include periods during which cwnd has not been updated due to
     * application-limited behavior". Two such periods move the epoch forward by their length: from an ACK that arrived
     * application-limited to the next one that did not ([pausedSince]), and from the moment nothing was left in flight to the
     * next send ([drainedAt], as Linux's tcp_cubic does on CA_EVENT_TX_START; quic-go restarts the epoch instead).
     */
    private var pausedSince: TimeMark = TimeMark.NEVER
    private var drainedAt: TimeMark = TimeMark.NEVER

    // HyStart++ (RFC 9406 section 4): rounds end on the ACK of a packet sent after the round began
    private var roundEndSent: TimeMark = TimeMark.NEVER
    private var roundSamples = 0
    private var currRttMin: Duration = Duration.INFINITE
    private var lastRttMin: Duration = Duration.INFINITE
    private var cssBaseline: Duration = Duration.INFINITE
    private var cssRounds = 0

    /** True while HyStart++ holds the flow in Conservative Slow Start. */
    public var inConservativeSlowStart: Boolean = false
        private set

    private fun initialWindow(mtu: Int): Long = minOf(10L * mtu, maxOf(14720L, 2L * mtu))

    private val inSlowStart: Boolean get() = cwnd < ssthresh

    /**
     * RFC 9406 section 4.3: "An implementation SHOULD use HyStart++ only for the initial slow start (when the ssthresh is at its
     * initial value of arbitrarily high per RFC 5681) and fall back to using standard slow start for the remainder of the
     * connection lifetime." Every congestion event sets a finite ssthresh, so the slow start after persistent congestion is
     * plain slow start. The MAY of the same section (HyStart++ for the restart window after a long idle period) is not taken:
     * this controller keeps its window across idle periods.
     */
    private val inHystart: Boolean get() = hystart && ssthresh == Long.MAX_VALUE

    override fun onPacketSent(
        now: TimeMark,
        bytes: Int,
    ) {
        if (bytesInFlight == 0L && drainedAt != TimeMark.NEVER) {
            if (pausedSince == TimeMark.NEVER && epochStart != TimeMark.NEVER && now > drainedAt) epochStart += now - drainedAt
            drainedAt = TimeMark.NEVER
        } // idle with nothing in flight (an application-limited pause already covers that time)
        bytesInFlight += bytes
        lastSent = now
    }

    /** The sample of the ACK being processed; it belongs to the round of the packets that ACK acknowledges, so it is consumed in [onAck]. */
    private var pendingSample: Duration = Duration.INFINITE

    override fun onRttSample(
        now: TimeMark,
        latest: Duration,
        min: Duration,
    ) {
        if (inHystart && inSlowStart) pendingSample = latest
    }

    /** RFC 9406 section 4.2 for one ACK in slow start: every sample of the round counts; the checks run once N_RTT_SAMPLE arrived. */
    private fun consumeSample() {
        val s = pendingSample
        if (s == Duration.INFINITE) return
        pendingSample = Duration.INFINITE
        roundSamples++
        if (s < currRttMin) currRttMin = s
        if (roundSamples < N_RTT_SAMPLE) return
        if (!inConservativeSlowStart) {
            if (lastRttMin == Duration.INFINITE) return
            val thresh = (lastRttMin / MIN_RTT_DIVISOR).coerceIn(MIN_RTT_THRESH, MAX_RTT_THRESH)
            if (currRttMin >= lastRttMin + thresh) {
                inConservativeSlowStart = true
                cssBaseline = currRttMin
                cssRounds = 0
            } // the RTT rose: approach the limit carefully, from this round's minimum
        } else if (currRttMin < cssBaseline) {
            inConservativeSlowStart = false
            cssBaseline = Duration.INFINITE
            cssRounds = 0
        } // the increase was spurious: back to plain slow start
    }

    private fun endRound() {
        if (inConservativeSlowStart && ++cssRounds >= CSS_ROUNDS) {
            ssthresh = cwnd
            // RFC 9438 section 4.10: "When CUBIC uses HyStart++ [RFC9406], it may exit the first slow start without incurring any
            // packet loss and thus W_max is undefined. In this special case, CUBIC sets cwnd_prior = cwnd and switches to
            // congestion avoidance" (W_max, K and W_est are set by the first congestion avoidance ACK, as after a timeout)
            cwndPrior = cwnd
            inConservativeSlowStart = false
        } // section 4.2: CSS_ROUNDS rounds (the partial one it began in counts) end slow start
        lastRttMin = currRttMin
        currRttMin = Duration.INFINITE
        roundSamples = 0
    }

    override fun onAck(
        now: TimeMark,
        sentTime: TimeMark,
        bytes: Int,
        smoothedRtt: Duration,
        appLimited: Boolean,
    ) {
        bytesInFlight -= bytes
        if (inHystart &&
            inSlowStart
        ) {
            if (roundEndSent == TimeMark.NEVER ||
                sentTime > roundEndSent
            ) {
                if (roundEndSent != TimeMark.NEVER) endRound()
                roundEndSent = lastSent
            }
            consumeSample()
        }
        grow(now, sentTime, bytes, smoothedRtt, appLimited)
        if (bytesInFlight == 0L) drainedAt = now
    }

    private fun grow(
        now: TimeMark,
        sentTime: TimeMark,
        bytes: Int,
        smoothedRtt: Duration,
        appLimited: Boolean,
    ) {
        if (appLimited) {
            pause(now)
            return
        }
        if (recoveryStart != TimeMark.NEVER && sentTime <= recoveryStart) return
        if (inSlowStart) {
            cwnd += if (inConservativeSlowStart) (bytes / CSS_GROWTH_DIVISOR).toLong() else bytes.toLong()
            return
        }
        // congestion avoidance (RFC 9438 section 4.2): the cubic target one RTT ahead, clamped to [cwnd, 1.5 cwnd]
        if (epochStart == TimeMark.NEVER) {
            epochStart = now
            wMax = cwnd
            k = 0.0
            wEst = cwnd.toDouble()
        } else if (pausedSince != TimeMark.NEVER && pausedSince < now) {
            epochStart += now - pausedSince
        } // the application-limited ACKs since then did not move the window
        pausedSince = TimeMark.NEVER
        val t = (now - epochStart + smoothedRtt).inWholeNanoseconds / 1e9
        val d = t - k
        var target = wMax + (C * d * d * d * mss).toLong()
        if (target < cwnd) {
            target = cwnd
        } else if (target > cwnd * 3 / 2) {
            target = cwnd * 3 / 2
        }
        cwnd += (target - cwnd) * bytes / cwnd
        // Reno-friendly region (section 4.3): W_est grows alpha segments per RTT, cwnd never falls behind it; once W_est is back at
        // the window before the reduction, alpha is 1 ("the sender SHOULD set alpha_cubic to 1"): Reno's own rate from there on
        wEst += alpha * bytes.toDouble() * mss / cwnd
        if (alpha < 1.0 && wEst >= cwndPrior) alpha = 1.0
        if (wEst > cwnd) cwnd = wEst.toLong()
    }

    /** RFC 9002 appendix B.5 InCongestionRecovery: [sentTime] is not after the start of the current recovery period. */
    internal fun inCongestionRecovery(sentTime: TimeMark): Boolean = recoveryStart != TimeMark.NEVER && sentTime <= recoveryStart

    /**
     * The minimum window, 2 datagrams (RFC 9002 section 7.2), in the datagram size it is counted in: that follows a
     * smaller size at once ([onMtuUpdate]) and a larger one only when the window holds two such datagrams by its own
     * growth. RFC 8899 section 3 item 7: "An update to the PLPMTU (or MPS) MUST NOT increase the congestion window measured
     * in bytes ... Therefore, an increase in the packet size does not cause an increase in the data rate in bytes per
     * second." A minimum counted in the larger size at once would lift a smaller window at its next reduction
     * (`max(cwnd / 2, minimum)`, the collapse of persistent congestion): an increase in bytes that only the update caused.
     */
    private fun minimumWindow(): Long {
        val wanted = 2L * mss
        if (minWindow < wanted && cwnd >= wanted) minWindow = wanted
        return minWindow
    }

    private fun congestionEvent(
        now: TimeMark,
        sentTime: TimeMark,
    ) {
        if (inCongestionRecovery(sentTime)) return
        recoveryStart = now
        cwndPrior = cwnd
        alpha = ALPHA
        // fast convergence (section 4.7): W_max = cwnd (1 + beta) / 2
        wMax = if (cwnd < wMax) cwnd * (BETA_DEN + BETA_NUM) / (2 * BETA_DEN) else cwnd
        cwnd = maxOf(cwnd * BETA_NUM / BETA_DEN, minimumWindow())
        ssthresh = cwnd
        epochStart = now
        pausedSince = TimeMark.NEVER
        k = cbrt((wMax - cwnd).toDouble() / mss / C)
        wEst = cwnd.toDouble()
        inConservativeSlowStart = false
        pendingSample = Duration.INFINITE // HyStart++ is over for good (ssthresh is finite now)
    }

    override fun onLoss(
        now: TimeMark,
        lostBytes: Int,
        largestLostSentTime: TimeMark,
        persistentCongestion: Boolean,
    ) {
        bytesInFlight -= lostBytes
        congestionEvent(now, largestLostSentTime)
        if (persistentCongestion) {
            cwnd = minimumWindow()
            recoveryStart = TimeMark.NEVER
            epochStart = TimeMark.NEVER
        }
        if (bytesInFlight == 0L) drainedAt = now
    }

    private fun pause(now: TimeMark) {
        if (pausedSince == TimeMark.NEVER) pausedSince = now
    }

    override fun onEcnCe(
        now: TimeMark,
        sentTime: TimeMark,
    ) {
        congestionEvent(now, sentTime)
    }

    override fun onDiscarded(bytes: Int) {
        bytesInFlight -= bytes
    }

    /**
     * RFC 9002 section 7.2: the initial window is recalculated with the new size, and a window still at the initial one (slow
     * start, never grown or reduced) shrinks with a smaller size. A larger size never raises the window in bytes (RFC 8899
     * section 3 item 7: "An update to the PLPMTU (or MPS) MUST NOT increase the congestion window measured in bytes"),
     * neither here nor at the next reduction (`minimumWindow()`).
     */
    override fun onMtuUpdate(maxDatagramSize: Int) {
        val initial = cwnd == initialWindow(mss) && ssthresh == Long.MAX_VALUE
        mss = maxDatagramSize
        if (2L * maxDatagramSize < minWindow) minWindow = 2L * maxDatagramSize // down at once; up with the window ([minimumWindow])
        if (initial) cwnd = minOf(cwnd, initialWindow(maxDatagramSize))
    }

    /** 1.25 x cwnd per smoothed RTT (RFC 9002 section 7.7). */
    override fun pacingRate(smoothedRtt: Duration): Long = windowPacingRate(cwnd, smoothedRtt)

    /** The initial window (RFC 9002 section 7.7: "Senders SHOULD limit bursts to the initial congestion window"), at most 64 KiB or one datagram. */
    override val sendQuantum: Int get() = minOf(initialWindow(mss), maxOf(65_536L, mss.toLong())).toInt()

    private companion object {
        const val C = 0.4 // RFC 9438 section 5
        const val BETA_NUM = 7L
        const val BETA_DEN = 10L // beta = 0.7
        const val ALPHA = 3.0 * (1 - 0.7) / (1 + 0.7) // section 4.3
        val MIN_RTT_THRESH = 4.milliseconds
        val MAX_RTT_THRESH = 16.milliseconds
        const val MIN_RTT_DIVISOR = 8
        const val N_RTT_SAMPLE = 8
        const val CSS_GROWTH_DIVISOR = 4
        const val CSS_ROUNDS = 5 // RFC 9406 section 4.3
    }
}
