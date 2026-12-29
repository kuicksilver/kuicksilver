// Copyright 2026 The Kuicksilver Authors
// SPDX-License-Identifier: Apache-2.0
package io.kuicksilver.testkit

import io.ktor.utils.io.ByteReadChannel
import io.ktor.utils.io.ByteWriteChannel
import io.ktor.utils.io.readAvailable
import io.ktor.utils.io.writeFully
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlin.random.Random
import kotlin.time.Duration
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.milliseconds

/**
 * What a bad network does to each datagram, by a seed: some are lost, some come twice, and each takes a time of its own between
 * [shortest] and [longest], so that later ones overtake earlier ones. The fate of the n-th datagram to an address depends on
 * nothing but the seed and n. In a [virtualTest] a seed therefore gives nearly the same run again, often the very same: what is
 * random in a handshake (a signature's length) can still move a few datagrams.
 *
 * For the thread of one [virtualTest].
 */
public class SeededPath(
    private val scope: CoroutineScope,
    private val seed: Long,
    private val loss: Double = 0.05,
    private val twice: Double = 0.02,
    private val shortest: Duration = 2.milliseconds,
    private val longest: Duration = 30.milliseconds,
) {
    private class Way(
        val number: Int,
    ) {
        var sent = 0L
        var latest = -1L
    }

    private val ways = HashMap<Any, Way>()

    /** How many datagrams got lost: a test that needs a bad network looks. */
    public var lost: Int = 0
        private set

    /** How many came twice. */
    public var doubled: Int = 0
        private set

    /** How many arrived after one that was sent later. */
    public var overtaken: Int = 0
        private set

    /** Sends one datagram on its way to the address [to]: [arrive] runs when it gets there, not at all or twice, as the seed says. */
    public fun convey(
        to: Any,
        arrive: () -> Unit,
    ) {
        val way = ways.getOrPut(to) { Way(ways.size) }
        val n = way.sent++
        val r = Random(mix(mix(seed + way.number) + n))
        if (r.nextDouble() < loss) {
            lost++
            return
        }
        val copies = if (r.nextDouble() < twice) 2 else 1
        if (copies == 2) doubled++
        repeat(copies) {
            val time = r.nextLong(shortest.inWholeMicroseconds, longest.inWholeMicroseconds + 1).microseconds
            scope.launch {
                delay(time)
                if (n < way.latest) overtaken++ else way.latest = n
                arrive()
            }
        }
    }
}

/** Writes the first [size] of these bytes to [out], in pieces of [random]'s sizes from one array that is used again at once. */
public suspend fun SourcedBytes.writeTo(
    out: ByteWriteChannel,
    size: Long,
    random: Random,
) {
    val piece = ByteArray(random.nextInt(1, 20_000))
    var at = 0L
    while (at < size) {
        val n = minOf(random.nextInt(1, piece.size + 1).toLong(), size - at).toInt()
        fill(piece, at, 0, n)
        out.writeFully(piece, 0, n)
        if (random.nextBoolean()) out.flush()
        at += n
    }
    out.flush()
}

/**
 * Reads [input] until it ends. Returns what failed it, or null when it ended by itself; throws [CorruptDataError] at a wrong
 * byte. What came is in [SourcedCheck.received] and has been checked to the last byte.
 */
public suspend fun SourcedCheck.readFrom(input: ByteReadChannel): Throwable? {
    val piece = ByteArray(8192)
    val failure =
        try {
            while (true) {
                val n = input.readAvailable(piece, 0, piece.size)
                if (n < 0) break
                accept(piece, 0, n)
            }
            input.closedCause
        } catch (e: CorruptDataError) {
            throw e
        } catch (e: Throwable) {
            e
        }
    prefix()
    return failure
}
